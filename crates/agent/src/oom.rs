//! Processes the kernel kills for lack of memory, told to the hub once each
//! (`AgentMessage::OomKills`).
//!
//! The kernel counts them (`procfs::oom_kills`), checked every `CHECK_EVERY`.
//! When the count grows, the agent reads the kernel's log through the
//! server's journal (`journalctl -k`, see `host::output`): its `oom-kill:`
//! lines name the process and its control group, so its container. Where the
//! journal cannot be read, Docker's `oom` events name the container. A kill
//! nothing names within `NAMELESS_AFTER` is told with its time only.
//!
//! What is not told yet outlives the hub's connection (`Tracker`): kills
//! during a disconnection are told on the next one.

use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use hinoko_protocol::{AgentMessage, OomKill};
use tokio::sync::{Mutex, mpsc};

use crate::{docker::Docker, host, procfs};

/// Time between two looks at the kernel's count.
pub const CHECK_EVERY: Duration = Duration::from_secs(5);
/// How long a counted kill waits for a name before it is told without one.
const NAMELESS_AFTER: TimeDelta = TimeDelta::seconds(15);
/// How much earlier than the previous check the log is read from: the
/// journal's clock and the agent's may differ a little.
const LOG_SLACK: TimeDelta = TimeDelta::seconds(2);
/// Longest wait for the journal.
const LOG_TIMEOUT: Duration = Duration::from_secs(10);
/// Most kills told at once without a name: past it the count is garbage.
const MOST_NAMELESS: u64 = 100;
/// Docker's events about a container that ran out of memory.
const OOM_EVENTS: &str = r#"{"type":["container"],"event":["oom"]}"#;
/// Wait before following Docker's events again after they stopped.
const FOLLOW_AGAIN: Duration = Duration::from_secs(30);
/// Most container names kept from Docker's events.
const MOST_NAMES: usize = 100;

/// Watches for kills while the hub is connected, telling them on `out`.
/// Runs until dropped.
pub async fn watch(
    root: PathBuf,
    docker: Docker,
    tracker: Arc<Mutex<Tracker>>,
    out: mpsc::UnboundedSender<AgentMessage>,
) {
    let (seen, mut events) = mpsc::unbounded_channel::<Seen>();
    let checking = async {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The names Docker gave in its events, by container id: a container
        // run with `--rm` is gone by the time the kernel log is read.
        let mut names = HashMap::new();
        loop {
            tick.tick().await;
            let mut named = Vec::new();
            while let Ok(Seen { id, name }) = events.try_recv() {
                let name = match name {
                    Some(name) => name,
                    None => container_name(&docker, &names, &id).await,
                };
                if names.len() >= MOST_NAMES {
                    names.clear();
                }
                names.insert(id, name.clone());
                named.push((Utc::now(), name));
            }
            let kills = check(&root, &docker, &names, &tracker, named).await;
            if !kills.is_empty() && out.send(AgentMessage::OomKills { kills }).is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = follow_docker(&docker, &seen) => {}
        () = checking => {}
    }
}

/// One look: the kernel's count, then the names of the kills it grew by.
async fn check(
    root: &Path,
    docker: &Docker,
    names: &HashMap<String, String>,
    tracker: &Mutex<Tracker>,
    docker_named: Vec<(DateTime<Utc>, String)>,
) -> Vec<OomKill> {
    let mut tracker = tracker.lock().await;
    let now = Utc::now();
    tracker.count(now, procfs::oom_kills(Path::new(procfs::PROC)));
    let logged = match tracker.log_since() {
        Some(since) => match read_log(root, since).await {
            Some(logged) => {
                let mut kills = Vec::with_capacity(logged.len());
                for kill in logged {
                    let container = match &kill.container_id {
                        Some(id) => Some(container_name(docker, names, id).await),
                        None => None,
                    };
                    kills.push(OomKill {
                        at: kill.at,
                        process: kill.process,
                        pid: kill.pid,
                        container,
                    });
                }
                Some(kills)
            }
            None => None,
        },
        None => None,
    };
    tracker.settle(Utc::now(), logged, docker_named)
}

/// The kills in the server's kernel log since `since`; none when the journal
/// cannot be read.
async fn read_log(root: &Path, since: DateTime<Utc>) -> Option<Vec<Logged>> {
    let since = format!("--since=@{}", since.timestamp());
    let args = ["-k", "-q", "--no-pager", "-o", "short-unix", since.as_str()];
    match host::output(root, "journalctl", &args, LOG_TIMEOUT).await {
        Ok(output) => Some(logged_kills(&output)),
        Err(err) => {
            tracing::debug!(?err, "cannot read the kernel log");
            None
        }
    }
}

/// A container's name: as Docker's events gave it, as Docker says now, or
/// the start of its id once it is gone.
async fn container_name(docker: &Docker, names: &HashMap<String, String>, id: &str) -> String {
    if let Some(name) = names.get(id) {
        return name.clone();
    }
    match docker.get(id).await {
        Ok(container) => container.name,
        Err(_) => id.chars().take(12).collect(),
    }
}

/// A container Docker says ran out of memory.
struct Seen {
    id: String,
    name: Option<String>,
}

/// Hands on `seen` each container Docker says ran out of memory; again
/// `FOLLOW_AGAIN` after its events stop or cannot be followed.
async fn follow_docker(docker: &Docker, seen: &mpsc::UnboundedSender<Seen>) {
    loop {
        match docker.events(OOM_EVENTS).await {
            Ok(mut events) => {
                while let Some(mut event) = events.next().await {
                    if event.action != "oom" {
                        continue;
                    }
                    let name = event.actor.attributes.remove("name");
                    if seen
                        .send(Seen {
                            id: event.actor.id,
                            name,
                        })
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Err(failure) => {
                tracing::debug!(message = %failure.message, "cannot follow Docker's oom events");
            }
        }
        tokio::time::sleep(FOLLOW_AGAIN).await;
    }
}

// ---------------------------------------------------------------- the kernel log

/// A kill as the kernel logged it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Logged {
    at: DateTime<Utc>,
    process: Option<String>,
    pid: Option<u32>,
    /// The Docker container whose control group the process was in.
    container_id: Option<String>,
}

/// The kills in `journalctl -o short-unix` output: its `oom-kill:` lines,
/// such as `1765530000.123456 web-01 kernel: oom-kill:constraint=…,
/// task_memcg=/system.slice/docker-<id>.scope,task=python3,pid=4242,uid=0`.
fn logged_kills(output: &str) -> Vec<Logged> {
    output
        .lines()
        .filter_map(|line| {
            let (time, rest) = line.split_once(' ')?;
            let (_, fields) = rest.split_once("oom-kill:")?;
            let field = |key: &str| {
                fields
                    .split(',')
                    .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
            };
            Some(Logged {
                at: unix_time(time)?,
                process: field("task").map(str::to_owned),
                pid: field("pid").and_then(|p| p.parse().ok()),
                container_id: field("task_memcg").and_then(container_of),
            })
        })
        .collect()
}

/// `1765530000.123456`: seconds since the epoch, with microseconds.
fn unix_time(text: &str) -> Option<DateTime<Utc>> {
    let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = fraction.get(..fraction.len().min(9))?;
    let nanos = if digits.is_empty() {
        0
    } else {
        format!("{digits:0<9}").parse().ok()?
    };
    DateTime::from_timestamp(seconds.parse().ok()?, nanos)
}

/// The Docker container a control group belongs to: `docker-<id>.scope`
/// with systemd, `docker/<id>` without.
fn container_of(cgroup: &str) -> Option<String> {
    let parts: Vec<&str> = cgroup.split('/').collect();
    parts.iter().enumerate().find_map(|(i, part)| {
        let id = part
            .strip_prefix("docker-")
            .and_then(|p| p.strip_suffix(".scope"))
            .or_else(|| (i > 0 && parts[i - 1] == "docker").then_some(*part))?;
        (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_owned())
    })
}

// ---------------------------------------------------------------- telling each kill once

/// A counted kill nothing named yet.
#[derive(Debug, Clone, Copy)]
struct Nameless {
    /// The check before the one that counted it: it happened since.
    after: DateTime<Utc>,
    noticed: DateTime<Utc>,
}

/// The kills counted and named, and those told, across connections.
#[derive(Debug)]
pub struct Tracker {
    /// The kernel's count at the last check, when it gives one.
    count: Option<u64>,
    checked_at: DateTime<Utc>,
    nameless: VecDeque<Nameless>,
    /// Kills the log named before the count showed them.
    ahead: u64,
    /// Containers Docker said ran out of memory, no counted kill matched yet.
    docker: VecDeque<(DateTime<Utc>, String)>,
    /// The time of the last kill told from the log: none at or before it
    /// is told again.
    last_logged: DateTime<Utc>,
}

impl Tracker {
    /// Kills before `now` are not told.
    pub fn new(now: DateTime<Utc>, count: Option<u64>) -> Self {
        Self {
            count,
            checked_at: now,
            nameless: VecDeque::new(),
            ahead: 0,
            docker: VecDeque::new(),
            last_logged: now,
        }
    }

    /// Starts from the kernel's count now.
    pub fn now() -> Self {
        Self::new(Utc::now(), procfs::oom_kills(Path::new(procfs::PROC)))
    }

    /// Takes the kernel's count at `now`: the kills it grew by wait for a name.
    fn count(&mut self, now: DateTime<Utc>, count: Option<u64>) {
        let grown = match (self.count, count) {
            (Some(before), Some(now)) => now.saturating_sub(before),
            _ => 0,
        };
        if count.is_some() {
            self.count = count;
        }
        let absorbed = grown.min(self.ahead);
        self.ahead -= absorbed;
        for _ in 0..(grown - absorbed).min(MOST_NAMELESS) {
            self.nameless.push_back(Nameless {
                after: self.checked_at,
                noticed: now,
            });
        }
        self.checked_at = now;
    }

    /// Since when to read the kernel's log, when kills wait for a name.
    fn log_since(&self) -> Option<DateTime<Utc>> {
        self.nameless.front().map(|n| n.after - LOG_SLACK)
    }

    /// The kills to tell, from what the log named (none when it could not be
    /// read) and the containers Docker said ran out of memory.
    fn settle(
        &mut self,
        now: DateTime<Utc>,
        logged: Option<Vec<OomKill>>,
        docker: Vec<(DateTime<Utc>, String)>,
    ) -> Vec<OomKill> {
        let mut told: Vec<OomKill> = Vec::new();
        for kill in logged.unwrap_or_default() {
            if kill.at <= self.last_logged {
                continue;
            }
            self.last_logged = kill.at;
            if self.nameless.pop_front().is_none() && self.count.is_some() {
                self.ahead += 1;
            }
            // Docker's event about it, if any, is the same kill.
            if let Some(name) = &kill.container
                && let Some(at) = self.docker.iter().position(|(_, n)| n == name)
            {
                self.docker.remove(at);
            }
            told.push(kill);
        }
        for (at, name) in docker {
            if !told.iter().any(|k| k.container.as_ref() == Some(&name)) {
                self.docker.push_back((at, name));
            }
        }
        let in_container = |at, name| OomKill {
            at,
            process: None,
            pid: None,
            container: Some(name),
        };
        if self.count.is_none() {
            // Without the kernel's count, Docker's events are all there is.
            told.extend(self.docker.drain(..).map(|(at, n)| in_container(at, n)));
            return told;
        }
        while !self.nameless.is_empty() {
            let Some((at, name)) = self.docker.pop_front() else {
                break;
            };
            self.nameless.pop_front();
            told.push(in_container(at, name));
        }
        // An event no kill came with: the container hit its limit and got
        // its memory back.
        self.docker.retain(|(at, _)| now - *at < NAMELESS_AFTER);
        while let Some(n) = self.nameless.front().copied() {
            if now - n.noticed < NAMELESS_AFTER {
                break;
            }
            self.nameless.pop_front();
            told.push(OomKill {
                at: n.noticed,
                process: None,
                pid: None,
                container: None,
            });
        }
        told
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "4f1c2a9b8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3";

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_765_530_000 + seconds, 0).unwrap()
    }

    fn named(at: DateTime<Utc>, process: &str, container: Option<&str>) -> OomKill {
        OomKill {
            at,
            process: Some(process.into()),
            pid: Some(4242),
            container: container.map(Into::into),
        }
    }

    #[test]
    fn reads_the_kills_of_the_kernel_log() {
        let output = format!(
            "1765530001.250000 web-01 kernel: python3 invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0\n\
             1765530001.250100 web-01 kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=docker-{ID}.scope,\
             mems_allowed=0,2,oom_memcg=/system.slice/docker-{ID}.scope,task_memcg=/system.slice/docker-{ID}.scope,task=python3,pid=4242,uid=0\n\
             1765530001.250200 web-01 kernel: Memory cgroup out of memory: Killed process 4242 (python3) total-vm:1234kB\n\
             1765530009.5 web-01 kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,\
             task_memcg=/user.slice/user-1000.slice/session-3.scope,task=java,pid=999,uid=1000\n\
             garbage oom-kill:task=x\n"
        );
        let kills = logged_kills(&output);
        assert_eq!(
            kills,
            [
                Logged {
                    at: DateTime::from_timestamp(1_765_530_001, 250_100_000).unwrap(),
                    process: Some("python3".into()),
                    pid: Some(4242),
                    container_id: Some(ID.into()),
                },
                Logged {
                    at: DateTime::from_timestamp(1_765_530_009, 500_000_000).unwrap(),
                    process: Some("java".into()),
                    pid: Some(999),
                    container_id: None,
                },
            ]
        );
    }

    #[test]
    fn finds_the_container_of_a_control_group() {
        assert_eq!(
            container_of(&format!("/system.slice/docker-{ID}.scope")).as_deref(),
            Some(ID)
        );
        assert_eq!(container_of(&format!("/docker/{ID}")).as_deref(), Some(ID));
        assert_eq!(
            container_of(&format!("/docker/{ID}/init.scope")).as_deref(),
            Some(ID)
        );
        assert_eq!(
            container_of("/user.slice/user-1000.slice/session-3.scope"),
            None
        );
        assert_eq!(container_of("/docker/not-an-id"), None);
        assert_eq!(container_of("/system.slice/docker-1234.scope"), None);
    }

    #[test]
    fn reads_unix_times() {
        assert_eq!(unix_time("1765530000"), Some(at(0)));
        assert_eq!(
            unix_time("1765530000.000001"),
            Some(DateTime::from_timestamp(1_765_530_000, 1_000).unwrap())
        );
        assert_eq!(unix_time("soon"), None);
    }

    #[test]
    fn the_log_names_a_counted_kill() {
        let mut t = Tracker::new(at(0), Some(3));
        t.count(at(5), Some(3));
        assert_eq!(t.log_since(), None, "nothing to name");
        assert!(t.settle(at(5), None, Vec::new()).is_empty());

        t.count(at(10), Some(4));
        assert_eq!(t.log_since(), Some(at(3)), "since the previous check");
        let kill = named(at(8), "python3", Some("shop-web-1"));
        // Docker tells of the same kill.
        let docker = vec![(at(9), "shop-web-1".to_owned())];
        let told = t.settle(at(10), Some(vec![kill.clone()]), docker);
        assert_eq!(told, std::slice::from_ref(&kill));

        // Read again, the same line is not told twice; Docker's event is gone.
        t.count(at(15), Some(4));
        assert!(t.settle(at(15), Some(vec![kill]), Vec::new()).is_empty());
        assert!(t.settle(at(40), None, Vec::new()).is_empty());
    }

    #[test]
    fn a_kill_logged_before_it_is_counted_is_told_once() {
        let mut t = Tracker::new(at(0), Some(0));
        t.count(at(5), Some(1));
        let first = named(at(4), "a", None);
        let second = named(at(5), "b", None);
        let told = t.settle(at(5), Some(vec![first.clone(), second.clone()]), Vec::new());
        assert_eq!(told, [first, second]);
        // The count catches up: nothing waits for a name.
        t.count(at(10), Some(2));
        assert_eq!(t.log_since(), None);
        assert!(t.settle(at(30), None, Vec::new()).is_empty());
    }

    #[test]
    fn docker_names_the_container_when_the_log_cannot() {
        let mut t = Tracker::new(at(0), Some(0));
        t.count(at(5), Some(1));
        let docker = vec![(at(4), "shop-web-1".to_owned())];
        assert_eq!(
            t.settle(at(5), None, docker),
            [OomKill {
                at: at(4),
                process: None,
                pid: None,
                container: Some("shop-web-1".into())
            }]
        );
        // Docker's event comes first, the count with the next check.
        let docker = vec![(at(7), "shop-db-1".to_owned())];
        assert!(t.settle(at(8), None, docker).is_empty());
        t.count(at(10), Some(2));
        let told = t.settle(at(10), None, Vec::new());
        assert_eq!(told[0].container.as_deref(), Some("shop-db-1"));
    }

    #[test]
    fn a_kill_nothing_names_is_told_bare() {
        let mut t = Tracker::new(at(0), Some(0));
        t.count(at(5), Some(2));
        assert!(
            t.settle(at(5), None, Vec::new()).is_empty(),
            "waits for a name"
        );
        assert!(t.settle(at(10), Some(Vec::new()), Vec::new()).is_empty());
        let told = t.settle(at(20), None, Vec::new());
        let bare = OomKill {
            at: at(5),
            process: None,
            pid: None,
            container: None,
        };
        assert_eq!(told, [bare.clone(), bare]);
        assert_eq!(t.log_since(), None);
    }

    #[test]
    fn an_event_without_a_kill_is_dropped() {
        let mut t = Tracker::new(at(0), Some(0));
        let docker = vec![(at(1), "shop-web-1".to_owned())];
        assert!(t.settle(at(1), None, docker).is_empty());
        t.count(at(20), Some(0));
        assert!(t.settle(at(20), None, Vec::new()).is_empty());
        // A later kill is not taken for it.
        t.count(at(25), Some(1));
        assert!(t.settle(at(25), None, Vec::new()).is_empty());
        assert_eq!(t.settle(at(40), None, Vec::new())[0].container, None);
    }

    #[test]
    fn without_a_count_docker_events_are_kills() {
        let mut t = Tracker::new(at(0), None);
        t.count(at(5), None);
        assert_eq!(t.log_since(), None);
        let told = t.settle(at(5), None, vec![(at(4), "shop-web-1".to_owned())]);
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].container.as_deref(), Some("shop-web-1"));
    }

    #[test]
    fn kills_before_the_start_are_not_told() {
        let mut t = Tracker::new(at(100), Some(5));
        t.count(at(105), Some(6));
        let old = named(at(50), "old", None);
        let new = named(at(104), "new", None);
        assert_eq!(
            t.settle(at(105), Some(vec![old, new.clone()]), Vec::new()),
            [new]
        );
    }
}
