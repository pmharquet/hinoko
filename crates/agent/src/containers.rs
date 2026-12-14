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

use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream};
use hinoko_protocol::{
    AgentError, AgentMessage, AgentReply, AutoRestart, ContainerAction, ContainerInfo,
    ContainerState, ContainerStats, LogLine, LogsEnd, MAX_LOG_STREAMS,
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
        since: Option<DateTime<Utc>>,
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
mod tests {
    use std::{
        collections::VecDeque,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use hinoko_protocol::LogSource;

    use super::*;
    use crate::files::HostFs;

    fn line(text: &str) -> LogLine {
        LogLine {
            ts: None,
            source: LogSource::Stdout,
            text: text.into(),
        }
    }

    fn container(id: &str, restart_count: u32) -> ContainerInfo {
        ContainerInfo {
            id: id.into(),
            name: format!("{id}-name"),
            image: "busybox".into(),
            state: hinoko_protocol::ContainerState::Running,
            health: None,
            exit_code: None,
            ports: Vec::new(),
            compose_project: None,
            compose_service: None,
            working_dir: Some("/srv/app".into()),
            restart_count,
            created_at: DateTime::UNIX_EPOCH,
            started_at: None,
            finished_at: None,
        }
    }

    fn restart(id: &str, count: u32) -> AutoRestart {
        AutoRestart {
            container: format!("{id}-name"),
            working_dir: Some("/srv/app".into()),
            compose_project: None,
            count,
        }
    }

    #[test]
    fn tells_restarts_done_by_docker() {
        let watch = ContainerWatch::default();
        assert!(
            watch.reset(vec![container("a", 3)]).is_empty(),
            "first look"
        );
        assert!(watch.reset(vec![container("a", 3)]).is_empty());
        let mut restarts = watch.reset(vec![
            container("a", 5),
            container("b", 1),
            container("c", 0),
        ]);
        restarts.sort_by(|x, y| x.container.cmp(&y.container));
        assert_eq!(restarts, [restart("a", 2), restart("b", 1)]);
        // Started by hand: Docker counts from zero again.
        assert!(
            watch
                .reset(vec![container("a", 0), container("b", 1)])
                .is_empty()
        );
        assert_eq!(
            watch.update("a", Some(container("a", 1))),
            (true, Some(restart("a", 1)))
        );
        assert_eq!(watch.update("a", Some(container("a", 1))), (false, None));
        assert_eq!(watch.update("b", None), (true, None));
        assert_eq!(watch.update("b", None), (false, None));
        // Created since: counts from zero.
        assert_eq!(
            watch.update("d", Some(container("d", 2))),
            (true, Some(restart("d", 2)))
        );
    }

    /// Docker as a test makes it up: its containers, the event streams it
    /// hands out (none left: no Docker), and how often it was asked.
    #[derive(Default)]
    struct Fake {
        containers: Mutex<HashMap<String, ContainerInfo>>,
        streams: Mutex<VecDeque<mpsc::UnboundedReceiver<String>>>,
        lists: AtomicUsize,
        looks: AtomicUsize,
    }

    impl Fake {
        fn set(&self, container: ContainerInfo) {
            let mut containers = self.containers.lock().unwrap();
            containers.insert(container.id.clone(), container);
        }

        /// A new stream of events, handed out at the next subscription.
        fn stream(&self) -> mpsc::UnboundedSender<String> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.streams.lock().unwrap().push_back(rx);
            tx
        }

        fn asked(&self) -> (usize, usize) {
            (
                self.lists.load(Ordering::SeqCst),
                self.looks.load(Ordering::SeqCst),
            )
        }
    }

    impl Engine for Fake {
        type Events = mpsc::UnboundedReceiver<String>;

        async fn subscribe(&self) -> Result<Self::Events, Failure> {
            let stream = self.streams.lock().unwrap().pop_front();
            stream.ok_or_else(|| Failure::new(AgentError::NoDocker, "no Docker"))
        }

        async fn all(&self) -> Result<Vec<ContainerInfo>, Failure> {
            self.lists.fetch_add(1, Ordering::SeqCst);
            Ok(self.containers.lock().unwrap().values().cloned().collect())
        }

        async fn one(&self, id: &str) -> Result<Option<ContainerInfo>, Failure> {
            self.looks.fetch_add(1, Ordering::SeqCst);
            Ok(self.containers.lock().unwrap().get(id).cloned())
        }
    }

    impl EventSource for mpsc::UnboundedReceiver<String> {
        async fn next(&mut self) -> Option<String> {
            self.recv().await
        }
    }

    fn names(watch: &ContainerWatch) -> Option<Vec<String>> {
        watch
            .list()
            .map(|list| list.into_iter().map(|c| c.name).collect())
    }

    #[derive(Debug, PartialEq)]
    enum Told {
        Restarts(Vec<AutoRestart>),
        Changed,
    }

    /// What the watch told the hub next.
    async fn told(rx: &mut mpsc::UnboundedReceiver<AgentMessage>) -> Told {
        match rx.recv().await.expect("still following") {
            AgentMessage::ContainerRestarts { restarts } => Told::Restarts(restarts),
            AgentMessage::ContainersChanged => Told::Changed,
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn follows_docker_events_and_tells_restarts() {
        let fake = Arc::new(Fake::default());
        fake.set(container("a", 0));
        fake.set(container("b", 2));
        let events = fake.stream();
        let watch = Arc::new(ContainerWatch::default());
        let (tell, mut rx) = mpsc::unbounded_channel();
        let follower = {
            let (fake, watch) = (fake.clone(), watch.clone());
            tokio::spawn(async move {
                follow_engine(&*fake, &watch, |message| {
                    let _ = tell.send(message);
                })
                .await;
            })
        };

        // One look at every container, then the list is told to have changed.
        assert_eq!(told(&mut rx).await, Told::Changed);
        assert_eq!(names(&watch), Some(vec!["a-name".into(), "b-name".into()]));
        assert_eq!(fake.asked(), (1, 0));

        // Nothing happens: Docker is asked nothing.
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(fake.asked(), (1, 0));
        assert!(rx.try_recv().is_err());

        // `a` crashes and its restart policy restarts it: Docker counted it by
        // the time it said `die`.
        let mut a = container("a", 1);
        a.state = hinoko_protocol::ContainerState::Restarting;
        fake.set(a.clone());
        events.send(a.id.clone()).unwrap();
        assert_eq!(told(&mut rx).await, Told::Restarts(vec![restart("a", 1)]));
        assert_eq!(told(&mut rx).await, Told::Changed);
        assert_eq!(fake.asked(), (1, 1), "only the container of the event");
        // Then `start`: a change, the same restart.
        a.state = hinoko_protocol::ContainerState::Running;
        fake.set(a.clone());
        events.send(a.id.clone()).unwrap();
        assert_eq!(told(&mut rx).await, Told::Changed);
        assert_eq!(watch.list().unwrap()[0], a);

        // A change's burst of events: each container looked at once.
        fake.set(container("c", 0));
        for id in ["b", "c", "b", "c", "c"] {
            events.send(id.into()).unwrap();
        }
        assert_eq!(told(&mut rx).await, Told::Changed, "`c` came, no restart");
        assert_eq!(fake.asked(), (1, 4));
        assert_eq!(names(&watch).unwrap().len(), 3);

        // An event that changed nothing shown: nothing told.
        events.send("b".into()).unwrap();
        tokio::time::sleep(SETTLE * 4).await;
        assert!(rx.try_recv().is_err());

        // Restarted by hand (the count goes back to zero), then removed.
        fake.set(container("a", 0));
        events.send("a".into()).unwrap();
        assert_eq!(told(&mut rx).await, Told::Changed);
        fake.containers.lock().unwrap().remove("c");
        events.send("c".into()).unwrap();
        assert_eq!(told(&mut rx).await, Told::Changed);
        assert_eq!(names(&watch), Some(vec!["a-name".into(), "b-name".into()]));

        // Docker stops sending events (restarted): the list is no longer
        // current, which is told, and `b` restarts meanwhile. Once Docker is
        // back, one look at every container tells it.
        let next = fake.stream();
        drop(events);
        assert_eq!(told(&mut rx).await, Told::Changed, "no longer live");
        assert_eq!(watch.list(), None);
        fake.set(container("b", 5));
        assert_eq!(told(&mut rx).await, Told::Restarts(vec![restart("b", 3)]));
        assert_eq!(told(&mut rx).await, Told::Changed);
        assert_eq!(fake.asked().0, 2);
        assert!(watch.list().is_some());

        // Docker goes away and stays away: told once, not at each try to
        // follow its events again.
        drop(next);
        assert_eq!(told(&mut rx).await, Told::Changed, "no longer live");
        assert_eq!(watch.list(), None);
        tokio::time::sleep(FOLLOW_AGAIN * 6).await;
        assert!(rx.try_recv().is_err());
        assert_eq!(fake.asked().0, 2, "no stream, no look");

        // Back, then gone with the hub's connection: no longer current
        // either, and nothing told (nobody is left to hear it).
        let last = fake.stream();
        assert_eq!(told(&mut rx).await, Told::Changed);
        assert!(watch.list().is_some());
        follower.abort();
        let _ = follower.await;
        assert_eq!(watch.list(), None);
        assert!(rx.try_recv().is_err());
        drop(last);
    }

    #[tokio::test]
    async fn answers_from_the_watch_while_it_is_current() {
        let docker = Docker::new(HostFs::new(
            std::env::temp_dir().join("hinoko-no-docker-here"),
        ));
        let watch = ContainerWatch::default();
        watch.reset(vec![container("b", 0), container("a", 0)]);
        let AgentReply::Containers { containers, live } = list(&docker, &watch).await else {
            panic!("containers expected");
        };
        assert!(live);
        assert_eq!(containers, [container("a", 0), container("b", 0)]);
        // Not current: Docker is asked (and is not there).
        watch.stale();
        assert!(matches!(
            list(&docker, &watch).await,
            AgentReply::Error {
                code: AgentError::NoDocker,
                ..
            }
        ));
    }

    /// A measure of Docker's: the container's CPU time and the server's, on
    /// 2 CPUs; Docker's own previous one when it measured twice.
    fn measure(total: u64, system: u64, before: Option<(u64, u64)>) -> Stats {
        let cpu = |total_usage, system_cpu_usage| CpuStats {
            cpu_usage: docker::CpuUsage {
                total_usage,
                percpu_usage: None,
            },
            system_cpu_usage,
            online_cpus: 2,
        };
        Stats {
            cpu_stats: cpu(total, system),
            precpu_stats: before.map_or_else(CpuStats::default, |(t, s)| cpu(t, s)),
            memory_stats: docker::MemoryStats::default(),
            ..Stats::default()
        }
    }

    #[test]
    fn compares_each_measure_with_the_last() {
        let measures = Measures::default();
        let start = Instant::now();
        let at = |secs: f64| start + Duration::from_secs_f64(secs);
        assert!(!measures.has_recent("a", start));
        // Docker measured twice: its own comparison, a core out of two.
        let first = measure(2_000, 10_000, Some((1_000, 8_000)));
        assert_eq!(measures.cpu("a", &first, start), Some(100.0));
        assert!(measures.has_recent("a", at(5.0)));
        // One shot 5 s later: compared with the last measure kept.
        assert_eq!(
            measures.cpu("a", &measure(2_500, 20_000, None), at(5.0)),
            Some(10.0)
        );
        // Asked again at once (another page): the same figure.
        assert_eq!(
            measures.cpu("a", &measure(2_600, 20_100, None), at(5.1)),
            Some(10.0)
        );
        assert_eq!(
            measures.cpu("a", &measure(3_500, 30_000, None), at(6.0)),
            Some(20.0)
        );
        // Too long without a measure: nothing to compare with until the next.
        let late = at(6.0) + RECENT;
        assert!(!measures.has_recent("a", late));
        assert_eq!(measures.cpu("a", &measure(9_000, 90_000, None), late), None);
        assert!(measures.has_recent("a", late));

        // A first measure without Docker's previous one tells nothing yet.
        assert_eq!(measures.cpu("b", &measure(100, 1_000, None), start), None);
        assert_eq!(
            measures.cpu("b", &measure(300, 2_000, None), at(2.0)),
            Some(40.0)
        );
        // Containers that stopped are forgotten.
        measures.keep(["b"].into_iter());
        assert!(!measures.has_recent("a", late));
        assert!(measures.has_recent("b", at(3.0)));
    }

    #[tokio::test]
    async fn measures_nothing_when_nothing_runs() {
        let docker = Docker::new(HostFs::new(
            std::env::temp_dir().join("hinoko-no-docker-here"),
        ));
        let watch = ContainerWatch::default();
        let mut stopped = container("a", 0);
        stopped.state = ContainerState::Exited;
        watch.reset(vec![stopped]);
        let measures = Measures::default();
        // From the watch: Docker is not asked.
        assert!(matches!(
            stats(&docker, &watch, &measures).await,
            AgentReply::ContainerStats { stats } if stats.is_empty()
        ));
        // One runs: Docker is asked (and is not there).
        watch.reset(vec![container("b", 0)]);
        assert!(matches!(
            stats(&docker, &watch, &measures).await,
            AgentReply::Error {
                code: AgentError::NoDocker,
                ..
            }
        ));
        watch.stale();
        assert!(matches!(
            stats(&docker, &watch, &measures).await,
            AgentReply::Error {
                code: AgentError::NoDocker,
                ..
            }
        ));
    }

    #[test]
    fn batches_by_lines_and_bytes() {
        let mut batch = Batch::default();
        for _ in 1..MAX_BATCH_LINES {
            assert!(batch.push(line("x")).is_none());
        }
        assert_eq!(batch.push(line("x")).unwrap().len(), MAX_BATCH_LINES);
        assert!(batch.take().is_none());
        assert!(batch.push(line("a")).is_none());
        let big = "y".repeat(MAX_BATCH_BYTES);
        assert_eq!(batch.push(line(&big)).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refuses_too_many_logs_and_forgets_failed_ones() {
        let (out, _rx) = mpsc::channel(1);
        let logs = LogStreams::new(out);
        let docker = Docker::new(HostFs::new(
            std::env::temp_dir().join("hinoko-no-docker-here"),
        ));
        let reply = logs.start(&docker, 1, "web", 10, None).await;
        assert!(matches!(
            reply,
            AgentReply::Error {
                code: AgentError::NoDocker,
                ..
            }
        ));
        assert!(logs.streams.lock().unwrap().is_empty());

        // Full: refused before asking Docker.
        logs.streams
            .lock()
            .unwrap()
            .extend((100..100 + MAX_LOG_STREAMS as u64).map(|id| (id, Stream::Starting)));
        let reply = logs.start(&docker, 2, "web", 10, None).await;
        assert!(matches!(
            reply,
            AgentReply::Error {
                code: AgentError::Busy,
                ..
            }
        ));
        logs.stop(100);
        assert_eq!(logs.streams.lock().unwrap().len(), MAX_LOG_STREAMS - 1);
    }
}
