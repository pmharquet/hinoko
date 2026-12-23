//! Answers the hub's requests about Docker containers, and follows their logs.
//!
//! A followed log is read by its own task, which sends its lines in batches
//! through a bounded queue: when the hub's connection is slow, the task waits
//! and Docker keeps the rest in its log file, so a chatty container never
//! fills the agent's memory.
//!
//! While connected to the hub, the agent follows Docker's container events
//! (`ContainerWatch`): it looks at every container once when it starts
//! following them, then only at the containers an event is about. The hub's
//! requests for the list are answered from what it keeps, and the hub is told
//! when the list changed and which containers their restart policy restarted
//! (their restart count grew). A server where nothing happens costs no call
//! to Docker.
//!
//! What running containers use is measured only when the hub asks, while a
//! page shows them. Docker gives a container's CPU time, not its use: the
//! agent keeps each one's last measure and compares the next with it, so a
//! measure is quick (`one-shot`); without a recent one, Docker measures twice,
//! a second apart.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, AutoRestart, ContainerAction, ContainerInfo,
    ContainerState, ContainerStats, LogLine, LogsEnd, MAX_LOG_STREAMS, Timestamp,
};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{
    docker::{self, CpuStats, Docker, LogReader, Stats},
    files::Failure,
};

/// How often a followed log sends what it read.
const FLUSH_EVERY: Duration = Duration::from_millis(150);
/// Most lines, and bytes of text, sent at once.
const MAX_BATCH_LINES: usize = 500;
const MAX_BATCH_BYTES: usize = 64 << 10;
/// Batches of every followed log waiting to be sent to the hub.
pub const LOG_QUEUE: usize = 32;
/// The Docker events after which a container is looked at again: what the
/// list shows changed (state, health, name), or it came or went.
const EVENTS: &str = r#"{"type":["container"],"event":["create","start","restart","die","stop","pause","unpause","destroy","rename","health_status"]}"#;
/// How long the events of one change (a container stopped, removed, created,
/// started) are let settle before looking.
const SETTLE: Duration = Duration::from_millis(250);
/// Wait before following Docker's events again after they stopped.
const FOLLOW_AGAIN: Duration = Duration::from_secs(10);
/// Containers measured at once.
const MEASURE_AT_ONCE: usize = 16;
/// How old a container's last measure may be to compare the next with it; an
/// older one would average its CPU over too long.
const RECENT: Duration = Duration::from_secs(30);
/// Shortest time between two measures compared: closer ones (two pages asking
/// at once) give the last figure again.
const MIN_GAP: Duration = Duration::from_secs(1);

/// The containers, from what the watch keeps while it follows Docker's
/// events; asked of Docker otherwise.
pub async fn list(docker: &Docker, watch: &ContainerWatch) -> AgentReply {
    if let Some(containers) = watch.list() {
        return AgentReply::Containers {
            containers,
            live: true,
        };
    }
    reply(
        docker
            .list()
            .await
            .map(|containers| AgentReply::Containers {
                containers,
                live: false,
            }),
    )
}

pub async fn act(docker: &Docker, container: &str, action: ContainerAction) -> AgentReply {
    reply(
        docker
            .act(container, action)
            .await
            .map(|container| AgentReply::Container { container }),
    )
}

/// Deletes a container that does not run.
pub async fn delete(docker: &Docker, container: &str) -> AgentReply {
    reply(
        docker
            .delete_stopped(container)
            .await
            .map(|()| AgentReply::Deleted),
    )
}

/// Deletes the images no container uses.
pub async fn prune_images(docker: &Docker) -> AgentReply {
    reply(
        docker
            .prune_images()
            .await
            .map(|pruned| AgentReply::ImagesPruned { pruned }),
    )
}

/// What the running containers use now.
pub async fn stats(docker: &Docker, watch: &ContainerWatch, measures: &Measures) -> AgentReply {
    let running = match watch.list() {
        Some(list) => list
            .into_iter()
            .filter(|c| c.state == ContainerState::Running)
            .map(|c| (c.id, c.name))
            .collect(),
        None => match docker.running().await {
            Ok(running) => running,
            Err(Failure { code, message }) => return AgentReply::Error { code, message },
        },
    };
    let now = Instant::now();
    let measured: Vec<_> = stream::iter(running)
        .map(|(id, name)| async move {
            let one_shot = measures.has_recent(&id, now);
            let stats = docker.stats(&id, one_shot).await;
            (id, name, stats)
        })
        .buffer_unordered(MEASURE_AT_ONCE)
        .collect()
        .await;
    let mut stats = Vec::with_capacity(measured.len());
    for (id, name, measure) in measured {
        match measure {
            Ok(measure) => stats.push(ContainerStats {
                cpu: measures.cpu(&id, &measure, now),
                memory: measure.memory_used(),
                memory_limit: measure.memory_stats.limit,
                id,
                name,
            }),
            Err(Failure {
                code: AgentError::NoDocker,
                message,
            }) => {
                return AgentReply::Error {
                    code: AgentError::NoDocker,
                    message,
                };
            }
            // Stopped or removed since it was listed.
            Err(failure) => {
                tracing::debug!(%id, message = %failure.message, "cannot measure a container")
            }
        }
    }
    measures.keep(stats.iter().map(|s| s.id.as_str()));
    stats.sort_by(|a, b| a.name.cmp(&b.name));
    AgentReply::ContainerStats { stats }
}

/// The last CPU measure of each running container, to tell the CPU it used
/// until the next one.
#[derive(Default)]
pub struct Measures {
    last: Mutex<HashMap<String, Measure>>,
}

struct Measure {
    cpu: CpuStats,
    at: Instant,
    /// The CPU it told.
    told: Option<f32>,
}

impl Measures {
    /// Whether the container has a measure recent enough to compare the next with.
    fn has_recent(&self, id: &str, now: Instant) -> bool {
        let last = self.last.lock().expect("measures lock poisoned");
        last.get(id)
            .is_some_and(|m| now.saturating_duration_since(m.at) < RECENT)
    }

    /// The CPU the container used: since Docker's own previous measure when
    /// it gave one, else since the last one kept here; none without either.
    fn cpu(&self, id: &str, stats: &Stats, now: Instant) -> Option<f32> {
        let mut last = self.last.lock().expect("measures lock poisoned");
        let told = match stats.cpu_since(&stats.precpu_stats) {
            Some(cpu) => Some(cpu),
            None => match last.get(id) {
                Some(m) if now.saturating_duration_since(m.at) < MIN_GAP => return m.told,
                Some(m) if now.saturating_duration_since(m.at) < RECENT => stats.cpu_since(&m.cpu),
                _ => None,
            },
        };
        last.insert(
            id.to_owned(),
            Measure {
                cpu: stats.cpu_stats.clone(),
                at: now,
                told,
            },
        );
        told
    }

    /// Forgets the containers that no longer run.
    fn keep<'a>(&self, running: impl Iterator<Item = &'a str>) {
        let running: HashSet<_> = running.collect();
        let mut last = self.last.lock().expect("measures lock poisoned");
        last.retain(|id, _| running.contains(id.as_str()));
    }
}

fn reply(result: Result<AgentReply, Failure>) -> AgentReply {
    result.unwrap_or_else(|Failure { code, message }| AgentReply::Error { code, message })
}

/// The server's containers as Docker last told, by id; kept across
/// connections to the hub, so restarts during a disconnection are told after.
#[derive(Default)]
pub struct ContainerWatch {
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    /// None before the first look.
    containers: Option<HashMap<String, ContainerInfo>>,
    /// Docker's events are followed since the last look at every container:
    /// `containers` is how Docker has them.
    current: bool,
}

impl ContainerWatch {
    /// The containers by name, while they are current.
    pub fn list(&self) -> Option<Vec<ContainerInfo>> {
        let known = self.known.lock().expect("watch lock poisoned");
        if !known.current {
            return None;
        }
        let mut containers: Vec<_> = known
            .containers
            .iter()
            .flat_map(HashMap::values)
            .cloned()
            .collect();
        containers.sort_by(|a, b| a.name.cmp(&b.name));
        Some(containers)
    }

    /// Takes every container, as a look at all of them found them; the
    /// containers whose restart count grew since (the first look only takes
    /// note). A container that showed up meanwhile counts from zero; a count
    /// going down (reset by a manual start) is no restart.
    fn reset(&self, containers: Vec<ContainerInfo>) -> Vec<AutoRestart> {
        let mut known = self.known.lock().expect("watch lock poisoned");
        let previous = known
            .containers
            .replace(containers.into_iter().map(|c| (c.id.clone(), c)).collect());
        known.current = true;
        let Some(previous) = previous else {
            return Vec::new();
        };
        known
            .containers
            .iter()
            .flatten()
            .filter_map(|(id, c)| restarted(previous.get(id), c))
            .collect()
    }

    /// Takes a container looked at again (none once it is gone): whether it
    /// changed, and its restarts since.
    fn update(&self, id: &str, container: Option<ContainerInfo>) -> (bool, Option<AutoRestart>) {
        let mut known = self.known.lock().expect("watch lock poisoned");
        let containers = known.containers.get_or_insert_default();
        match container {
            None => (containers.remove(id).is_some(), None),
            Some(container) => {
                let previous = containers.get(id);
                let found = (
                    previous != Some(&container),
                    restarted(previous, &container),
                );
                containers.insert(id.to_owned(), container);
                found
            }
        }
    }

    /// Docker's events are no longer followed: changes may go unseen. Whether
    /// the containers were current until then.
    fn stale(&self) -> bool {
        std::mem::take(&mut self.known.lock().expect("watch lock poisoned").current)
    }
}

/// The restarts of `container` since it was `before` (unknown: from zero).
fn restarted(before: Option<&ContainerInfo>, container: &ContainerInfo) -> Option<AutoRestart> {
    let before = before.map_or(0, |c| c.restart_count);
    (container.restart_count > before).then(|| AutoRestart {
        container: container.name.clone(),
        working_dir: container.working_dir.clone(),
        compose_project: container.compose_project.clone(),
        count: container.restart_count - before,
    })
}

/// Docker, as far as the watch asks it; a fake one in the tests.
trait Engine {
    type Events: EventSource;
    /// Starts following the container events of `EVENTS`.
    async fn subscribe(&self) -> Result<Self::Events, Failure>;
    /// Every container.
    async fn all(&self) -> Result<Vec<ContainerInfo>, Failure>;
    /// One container, by id; none once it is gone.
    async fn one(&self, id: &str) -> Result<Option<ContainerInfo>, Failure>;
}

/// Docker's container events, as the ids of the containers they are about.
trait EventSource {
    /// None once they stopped. Cancel-safe.
    async fn next(&mut self) -> Option<String>;
}

impl Engine for Docker {
    type Events = docker::Events;

    async fn subscribe(&self) -> Result<docker::Events, Failure> {
        self.events(EVENTS).await
    }

    async fn all(&self) -> Result<Vec<ContainerInfo>, Failure> {
        self.list().await
    }

    async fn one(&self, id: &str) -> Result<Option<ContainerInfo>, Failure> {
        match self.get(id).await {
            Ok(container) => Ok(Some(container)),
            Err(Failure {
                code: AgentError::NotFound,
                ..
            }) => Ok(None),
            Err(failure) => Err(failure),
        }
    }
}

impl EventSource for docker::Events {
    async fn next(&mut self) -> Option<String> {
        docker::Events::next(self).await.map(|event| event.actor.id)
    }
}

/// Follows Docker's container events, keeping `watch` up to date and handing
/// to `tell` what the hub is to know; again `FOLLOW_AGAIN` after they stop or
/// cannot be followed (no Docker). Runs until dropped.
pub async fn follow(docker: &Docker, watch: &ContainerWatch, tell: impl Fn(AgentMessage)) {
    follow_engine(docker, watch, tell).await;
}

async fn follow_engine(engine: &impl Engine, watch: &ContainerWatch, tell: impl Fn(AgentMessage)) {
    /// Not followed once dropped, however it ends (also with the hub's
    /// connection, when nobody is left to tell).
    struct Following<'a>(&'a ContainerWatch);
    impl Drop for Following<'_> {
        fn drop(&mut self) {
            self.0.stale();
        }
    }
    loop {
        let following = Following(watch);
        if let Err(failure) = follow_once(engine, watch, &tell).await {
            tracing::debug!(message = %failure.message, "cannot follow Docker's container events");
        }
        // The lists answered as live are no longer: told, the hub's clients
        // ask again and get them from Docker (or no Docker), asking every few
        // seconds until the events are followed again.
        if following.0.stale() {
            tell(AgentMessage::ContainersChanged);
        }
        drop(following);
        tokio::time::sleep(FOLLOW_AGAIN).await;
    }
}

/// Follows the events until they stop: a look at every container, then at
/// those the events of each change are about, once they settled.
async fn follow_once(
    engine: &impl Engine,
    watch: &ContainerWatch,
    tell: &impl Fn(AgentMessage),
) -> Result<(), Failure> {
    // Following first: a change during the look comes as an event after it.
    let mut events = engine.subscribe().await?;
    let restarts = watch.reset(engine.all().await?);
    tell_hub(tell, restarts, true);
    while let Some(first) = events.next().await {
        let mut ids = BTreeSet::from([first]);
        let settled = tokio::time::sleep(SETTLE);
        tokio::pin!(settled);
        let mut open = true;
        while open {
            tokio::select! {
                () = &mut settled => break,
                more = events.next() => match more {
                    Some(id) => {
                        ids.insert(id);
                    }
                    None => open = false,
                },
            }
        }
        let (mut changed, mut restarts) = (false, Vec::new());
        for id in ids.into_iter().filter(|id| !id.is_empty()) {
            let (differs, restart) = watch.update(&id, engine.one(&id).await?);
            changed |= differs;
            restarts.extend(restart);
        }
        tell_hub(tell, restarts, changed);
        if !open {
            break;
        }
    }
    Ok(())
}

fn tell_hub(tell: &impl Fn(AgentMessage), restarts: Vec<AutoRestart>, changed: bool) {
    if !restarts.is_empty() {
        tell(AgentMessage::ContainerRestarts { restarts });
    }
    if changed {
        tell(AgentMessage::ContainersChanged);
    }
}

enum Stream {
    /// Waiting for Docker to send the log.
    Starting,
    Running(JoinHandle<()>),
}

/// The logs followed for the hub, by stream id; all stop with the connection.
pub struct LogStreams {
    out: mpsc::Sender<AgentMessage>,
    streams: Mutex<HashMap<u64, Stream>>,
}

impl LogStreams {
    pub fn new(out: mpsc::Sender<AgentMessage>) -> Self {
        Self {
            out,
            streams: Mutex::default(),
        }
    }

    /// Follows a container's log as `stream`.
    pub async fn start(
        &self,
        docker: &Docker,
        stream: u64,
        container: &str,
        tail: u32,
        since: Option<Timestamp>,
    ) -> AgentReply {
        {
            let mut streams = self.streams.lock().expect("streams lock poisoned");
            streams.retain(|_, s| !matches!(s, Stream::Running(task) if task.is_finished()));
            if streams.len() >= MAX_LOG_STREAMS {
                return AgentReply::Error {
                    code: AgentError::Busy,
                    message: format!("{MAX_LOG_STREAMS} logs are followed already"),
                };
            }
            streams.insert(stream, Stream::Starting);
        }
        let reader = match docker.follow(container, tail, since).await {
            Ok(reader) => reader,
            Err(Failure { code, message }) => {
                self.forget(stream);
                return AgentReply::Error { code, message };
            }
        };
        let mut streams = self.streams.lock().expect("streams lock poisoned");
        // Stopped while Docker was asked: the reader goes, nobody wants the lines.
        if let Some(entry) = streams.get_mut(&stream) {
            *entry = Stream::Running(tokio::spawn(pump(reader, stream, self.out.clone())));
        }
        AgentReply::Following
    }

    pub fn stop(&self, stream: u64) {
        self.forget(stream);
    }

    fn forget(&self, stream: u64) {
        let removed = self
            .streams
            .lock()
            .expect("streams lock poisoned")
            .remove(&stream);
        if let Some(Stream::Running(task)) = removed {
            task.abort();
        }
    }
}

impl Drop for LogStreams {
    fn drop(&mut self) {
        let streams = self.streams.get_mut().expect("streams lock poisoned");
        for stream in streams.values() {
            if let Stream::Running(task) = stream {
                task.abort();
            }
        }
    }
}

/// Sends a log's lines in batches until it ends, then says why.
async fn pump(mut reader: LogReader, stream: u64, out: mpsc::Sender<AgentMessage>) {
    let mut batch = Batch::default();
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let send = |lines| out.send(AgentMessage::Logs { stream, lines });
    let reason = loop {
        tokio::select! {
            next = reader.next() => match next {
                Some(Ok(lines)) => {
                    for line in lines {
                        if let Some(full) = batch.push(line)
                            && send(full).await.is_err()
                        {
                            return;
                        }
                    }
                }
                Some(Err(failure)) => {
                    tracing::debug!(message = %failure.message, "container log failed");
                    break LogsEnd::Failed;
                }
                None => break LogsEnd::Stopped,
            },
            _ = tick.tick() => {
                if let Some(lines) = batch.take()
                    && send(lines).await.is_err()
                {
                    return;
                }
            }
        }
    };
    if let Some(lines) = batch.take()
        && send(lines).await.is_err()
    {
        return;
    }
    let _ = out.send(AgentMessage::LogsEnded { stream, reason }).await;
}

#[derive(Default)]
struct Batch {
    lines: Vec<LogLine>,
    bytes: usize,
}

impl Batch {
    /// Adds a line; hands the batch back once full.
    fn push(&mut self, line: LogLine) -> Option<Vec<LogLine>> {
        self.bytes += line.text.len();
        self.lines.push(line);
        if self.lines.len() >= MAX_BATCH_LINES || self.bytes >= MAX_BATCH_BYTES {
            self.take()
        } else {
            None
        }
    }

    fn take(&mut self) -> Option<Vec<LogLine>> {
        self.bytes = 0;
        (!self.lines.is_empty()).then(|| std::mem::take(&mut self.lines))
    }
}

#[cfg(test)]
mod tests;
