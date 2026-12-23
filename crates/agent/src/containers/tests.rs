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
        created_at: Timestamp::UNIX_EPOCH,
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
