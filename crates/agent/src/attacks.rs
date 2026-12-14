//! Attempts to get into the server, told to the hub (`AgentMessage::Attacks`):
//!
//! - SSH (`ssh`): sshd's wrong passwords, unknown usernames and connections
//!   closed before signing in, from the server's journal through `journalctl`
//!   or, without one, from `/var/log/auth.log` or `/var/log/secure`;
//! - the reverse proxy's access log (`http`), when it is on: requests for
//!   paths that scanners probe, and bursts of client errors to one address;
//! - the proxy's sign-in gate (`gate`): the requests it turns away.
//!
//! Logs are read every `READ_EVERY` from where the last read stopped (the
//! journal's cursor, the file's offset, the time of the access log's last
//! line), never again from their start; what they held before the agent
//! started is not told. Alike attempts read at once travel as one event with
//! their `count`. Where the reading stands and what is not told yet outlive
//! the hub's connection (`Attacks`): attempts made while it was down are
//! told on the next one.

mod http;
mod ssh;

use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Utc};
use hinoko_protocol::{
    AgentMessage, AttackEvent, AttackKind, MAX_ATTACK_EVENTS, MAX_ATTACK_HOST, MAX_ATTACK_PATH,
    MAX_ATTACK_USERNAME, SshLog,
};
use tokio::sync::mpsc;

use crate::docker::Docker;

/// Time between two reads of the logs.
pub const READ_EVERY: Duration = Duration::from_secs(15);
/// Most distinct events kept untold: past it, new ones are dropped until
/// the hub takes them.
const MOST_PENDING: usize = 20_000;

/// What makes two attempts alike.
type Key = (
    AttackKind,
    IpAddr,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The attempts not told yet, and where the reading of the logs stands,
/// across the connections to the hub.
pub struct Attacks {
    pending: Mutex<HashMap<Key, AttackEvent>>,
    /// Attempts dropped since the last warning, past `MOST_PENDING`.
    dropped: Mutex<u64>,
    readers: tokio::sync::Mutex<Readers>,
}

struct Readers {
    ssh: ssh::Reader,
    http: http::AccessLog,
}

impl Default for Attacks {
    fn default() -> Self {
        Self::new(Utc::now())
    }
}

impl Attacks {
    /// Logs are read from `now` on.
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            pending: Mutex::default(),
            dropped: Mutex::default(),
            readers: tokio::sync::Mutex::new(Readers {
                ssh: ssh::Reader::new(now),
                http: http::AccessLog::new(now),
            }),
        }
    }

    /// Keeps an attempt until the hub takes it, with those alike.
    pub fn record(
        &self,
        at: DateTime<Utc>,
        kind: AttackKind,
        address: IpAddr,
        target: Target<'_>,
        count: u32,
    ) {
        let cut = |text: Option<&str>, most: usize| {
            text.filter(|t| !t.is_empty())
                .map(|t| t.chars().take(most).collect::<String>())
        };
        let username = cut(target.username, MAX_ATTACK_USERNAME);
        let path = cut(target.path, MAX_ATTACK_PATH);
        let host = cut(target.host, MAX_ATTACK_HOST);
        let key = (kind, address, username, path, host);
        let mut pending = self.pending.lock().expect("attacks lock poisoned");
        if let Some(event) = pending.get_mut(&key) {
            event.count = event.count.saturating_add(count);
            event.at = event.at.min(at);
            return;
        }
        if pending.len() >= MOST_PENDING {
            *self.dropped.lock().expect("attacks lock poisoned") += u64::from(count);
            return;
        }
        let event = AttackEvent {
            at,
            kind,
            address: address.to_string(),
            username: key.2.clone(),
            path: key.3.clone(),
            host: key.4.clone(),
            count,
        };
        pending.insert(key, event);
    }

    /// Every attempt not told yet, the oldest first.
    pub(crate) fn take(&self) -> Vec<AttackEvent> {
        let dropped = std::mem::take(&mut *self.dropped.lock().expect("attacks lock poisoned"));
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "too many attempts to get in at once: some are not told"
            );
        }
        let pending = std::mem::take(&mut *self.pending.lock().expect("attacks lock poisoned"));
        let mut events: Vec<AttackEvent> = pending.into_values().collect();
        events.sort_by_key(|e| e.at);
        events
    }

    /// Keeps events the hub did not get, for the next connection.
    fn put_back(&self, events: Vec<AttackEvent>) {
        for event in events {
            let Ok(address) = event.address.parse() else {
                continue;
            };
            let target = Target {
                username: event.username.as_deref(),
                path: event.path.as_deref(),
                host: event.host.as_deref(),
            };
            self.record(event.at, event.kind, address, target, event.count);
        }
    }
}

/// What an attempt aimed at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Target<'a> {
    pub username: Option<&'a str>,
    pub path: Option<&'a str>,
    pub host: Option<&'a str>,
}

/// An event read from a log, before it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub at: DateTime<Utc>,
    pub kind: AttackKind,
    pub address: IpAddr,
    pub username: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub count: u32,
}

impl Read {
    fn keep(self, attacks: &Attacks) {
        let target = Target {
            username: self.username.as_deref(),
            path: self.path.as_deref(),
            host: self.host.as_deref(),
        };
        attacks.record(self.at, self.kind, self.address, target, self.count);
    }
}

/// Reads the logs every `READ_EVERY` while the hub is connected, telling it
/// the attempts on `out`, and where SSH attempts come from when that
/// changes. Runs until dropped.
pub async fn watch(
    root: PathBuf,
    docker: Docker,
    attacks: Arc<Attacks>,
    out: mpsc::UnboundedSender<AgentMessage>,
) {
    let mut told: Option<SshLog> = None;
    let mut tick = tokio::time::interval(READ_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        {
            let mut readers = attacks.readers.lock().await;
            let now = Utc::now();
            // Kept, and their source told, before the access log is read:
            // that read can take a while, and the hub's connection may end
            // meanwhile, which cuts it.
            for read in readers.ssh.read(&root, now).await {
                read.keep(&attacks);
            }
            let log = readers.ssh.log();
            if told.as_ref() != Some(&log) {
                if out
                    .send(AgentMessage::AttackSources { ssh: log.clone() })
                    .is_err()
                {
                    return;
                }
                told = Some(log);
            }
            for read in readers.http.read(&docker, now).await {
                read.keep(&attacks);
            }
        }
        let events = attacks.take();
        let mut chunks = events.chunks(MAX_ATTACK_EVENTS);
        while let Some(chunk) = chunks.next() {
            let message = AgentMessage::Attacks {
                events: chunk.to_vec(),
            };
            if out.send(message).is_err() {
                let mut left = chunk.to_vec();
                left.extend(chunks.flatten().cloned());
                attacks.put_back(left);
                return;
            }
        }
    }
}

/// An address as logs write it: IPv4, IPv6, in brackets or not; an
/// IPv4-mapped IPv6 address is its IPv4 one.
pub fn address(text: &str) -> Option<IpAddr> {
    let text = text.trim().trim_start_matches('[').trim_end_matches(']');
    match text.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)),
        v4 => Some(v4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_765_530_000 + seconds, 0).unwrap()
    }

    #[test]
    fn keeps_alike_attempts_as_one_event() {
        let attacks = Attacks::new(at(0));
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let root = Target {
            username: Some("root"),
            ..Target::default()
        };
        attacks.record(at(5), AttackKind::SshPassword, ip, root, 1);
        attacks.record(at(2), AttackKind::SshPassword, ip, root, 2);
        let admin = Target {
            username: Some("admin"),
            ..Target::default()
        };
        attacks.record(at(3), AttackKind::SshPassword, ip, admin, 1);
        let events = attacks.take();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].at, at(2), "the oldest first");
        assert_eq!(events[0].count, 3);
        assert_eq!(events[0].username.as_deref(), Some("root"));
        assert_eq!(events[1].username.as_deref(), Some("admin"));
        assert!(attacks.take().is_empty(), "told once");
    }

    #[test]
    fn cuts_long_targets_and_drops_empty_ones() {
        let attacks = Attacks::new(at(0));
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let long = "a".repeat(500);
        let target = Target {
            username: Some(""),
            path: Some(&long),
            host: Some("app.example.com"),
        };
        attacks.record(at(1), AttackKind::HttpScanner, ip, target, 1);
        let events = attacks.take();
        assert_eq!(events[0].username, None);
        assert_eq!(
            events[0].path.as_deref().map(str::len),
            Some(MAX_ATTACK_PATH)
        );
        assert_eq!(events[0].address, "2001:db8::1");
    }

    #[test]
    fn gives_back_what_the_hub_did_not_get() {
        let attacks = Attacks::new(at(0));
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        attacks.record(at(1), AttackKind::SshPreauth, ip, Target::default(), 4);
        let events = attacks.take();
        attacks.put_back(events.clone());
        assert_eq!(attacks.take(), events);
    }

    #[test]
    fn reads_addresses_as_logs_write_them() {
        assert_eq!(address("203.0.113.7"), "203.0.113.7".parse().ok());
        assert_eq!(address("[2001:db8::1]"), "2001:db8::1".parse().ok());
        assert_eq!(address("::ffff:203.0.113.7"), "203.0.113.7".parse().ok());
        assert_eq!(address("example.com"), None);
    }
}
