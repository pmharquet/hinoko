//! sshd's log: wrong passwords, unknown usernames and connections closed
//! before signing in.
//!
//! Read from the server's journal (`journalctl -t sshd -t sshd-session`, run
//! like `host::output`), each read after the cursor of the last entry read;
//! where it cannot be read, from the first syslog file found (`FILES`), each
//! read from the offset reached, a rotated file finished first.
//!
//! sshd writes several lines per connection, each with the pid of the process
//! handling it. A connection's wrong passwords and unknown username count, one
//! event each; its closing counts only when it tried neither, once. A
//! "Failed password for invalid user" line repeats the connection's
//! "Invalid user" one and does not count. Nothing counts after a successful
//! sign-in.

use std::{
    collections::{HashSet, VecDeque},
    io::{Read as _, Seek, SeekFrom},
    net::IpAddr,
    path::Path,
    time::Duration,
};

use chrono::{DateTime, Utc};
use hinoko_protocol::{AttackKind, SshLog};

use super::{Read, address};
use crate::host::{self, CommandError};

/// The syslog files sshd writes to without a journal: Debian and Ubuntu,
/// then Red Hat's family.
const FILES: [&str; 2] = ["/var/log/auth.log", "/var/log/secure"];
/// Longest wait for the journal.
const JOURNAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Most journal entries read at once: the next read goes on from there.
const MOST_ENTRIES: &str = "5000";
/// Most bytes of a file read at once: the next read goes on from there.
const MOST_BYTES: u64 = 1024 * 1024;
/// Connections remembered, by pid, to count each one's closing once.
const MOST_PIDS: usize = 4096;

/// Where the log is read from, and where the reading stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// Not looked for yet, or found nowhere.
    Unknown,
    /// The journal: after `cursor`, or since the reader started before the
    /// first entry read.
    Journal { cursor: Option<String> },
    /// A syslog file, at `offset` of the file `id` (its inode).
    File {
        path: &'static str,
        id: Option<u64>,
        offset: u64,
    },
}

/// sshd's log, read bit by bit.
pub struct Reader {
    source: Source,
    started: DateTime<Utc>,
    /// The last look found no log to read.
    unreadable: bool,
    connections: Connections,
}

impl Reader {
    /// Reads from `now` on.
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            source: Source::Unknown,
            started: now,
            unreadable: false,
            connections: Connections::default(),
        }
    }

    /// Where the log is read from.
    pub fn log(&self) -> SshLog {
        match &self.source {
            Source::Journal { .. } => SshLog::Journal,
            Source::File { path, .. } => SshLog::File {
                path: (*path).to_owned(),
            },
            Source::Unknown => SshLog::Unreadable,
        }
    }

    /// The attempts logged since the last read.
    pub async fn read(&mut self, root: &Path, now: DateTime<Utc>) -> Vec<Read> {
        let lines = match self.source.clone() {
            Source::Journal { cursor } => match self.journal(root, cursor).await {
                Ok(lines) => lines,
                Err(err) => {
                    tracing::debug!(?err, "cannot read sshd's journal");
                    Vec::new()
                }
            },
            Source::File { path, id, offset } => {
                let (lines, source) = read_file(root, path, id, offset);
                self.source = source;
                lines
            }
            Source::Unknown => self.find(root).await,
        };
        let unreadable = self.source == Source::Unknown;
        if unreadable && !self.unreadable {
            tracing::info!("sshd's log cannot be read: SSH attempts are not collected");
        }
        self.unreadable = unreadable;
        lines
            .iter()
            .filter_map(|line| self.connections.event(line, now))
            .collect()
    }

    /// Looks for the log: the journal, else a syslog file, read from its end.
    async fn find(&mut self, root: &Path) -> Vec<Line> {
        match self.journal(root, None).await {
            Ok(lines) => return lines,
            Err(err) => tracing::debug!(?err, "no journal to read sshd's log from"),
        }
        if let Some(source) = find_file(root) {
            self.source = source;
        }
        Vec::new()
    }

    /// The journal's entries after `cursor`, or since the reader started.
    async fn journal(
        &mut self,
        root: &Path,
        cursor: Option<String>,
    ) -> Result<Vec<Line>, CommandError> {
        let from = match &cursor {
            Some(cursor) => format!("--after-cursor={cursor}"),
            None => format!("--since=@{}", self.started.timestamp()),
        };
        let args = [
            "-q",
            "--no-pager",
            "-o",
            "short-unix",
            "--show-cursor",
            "-t",
            "sshd",
            "-t",
            "sshd-session",
            "-n",
            MOST_ENTRIES,
            from.as_str(),
        ];
        let output = host::output(root, "journalctl", &args, JOURNAL_TIMEOUT).await?;
        let (lines, next) = journal_lines(&output);
        self.source = Source::Journal {
            cursor: next.map(str::to_owned).or(cursor),
        };
        Ok(lines)
    }
}

/// The first syslog file found, to read from its end.
fn find_file(root: &Path) -> Option<Source> {
    FILES.into_iter().find_map(|path| {
        let (id, len) = file_id(root, path)?;
        Some(Source::File {
            path,
            id: Some(id),
            offset: len,
        })
    })
}

/// The lines of `journalctl -o short-unix --show-cursor`, and its cursor.
fn journal_lines(output: &str) -> (Vec<Line>, Option<&str>) {
    let mut cursor = None;
    let mut lines = Vec::new();
    for text in output.lines() {
        if let Some(c) = text.strip_prefix("-- cursor: ") {
            cursor = Some(c.trim());
        } else if let Some(line) = Line::parse(text) {
            lines.push(line);
        }
    }
    (lines, cursor)
}

/// A file's inode and length; none when it cannot be read.
fn file_id(root: &Path, path: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(host::resolve(root, path)?).ok()?;
    meta.is_file().then(|| (inode(&meta), meta.len()))
}

#[cfg(unix)]
fn inode(meta: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

#[cfg(not(unix))]
fn inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

/// The lines of `path` past `offset` in the file `id`, and where the next
/// read starts. A new file (rotated) is read from its start, after the rest
/// of the old one, found as `<path>.1`.
fn read_file(root: &Path, path: &'static str, id: Option<u64>, offset: u64) -> (Vec<Line>, Source) {
    let Some((now_id, len)) = file_id(root, path) else {
        return (Vec::new(), Source::Unknown);
    };
    let mut lines = Vec::new();
    let offset = match id {
        Some(id) if id == now_id && len >= offset => offset,
        // Truncated in place.
        Some(id) if id == now_id => 0,
        Some(old) => {
            let rotated = format!("{path}.1");
            if file_id(root, &rotated).is_some_and(|(id, _)| id == old) {
                lines.extend(read_from(root, &rotated, offset, u64::MAX).0);
            }
            0
        }
        None => len,
    };
    let (read, offset) = read_from(root, path, offset, MOST_BYTES);
    lines.extend(read);
    let source = Source::File {
        path,
        id: Some(now_id),
        offset,
    };
    (lines, source)
}

/// The whole lines of a file from `offset`, at most `most` bytes of them,
/// and the offset after the last.
fn read_from(root: &Path, path: &str, offset: u64, most: u64) -> (Vec<Line>, u64) {
    let read = || -> std::io::Result<Vec<u8>> {
        let mut file = std::fs::File::open(host::resolve(root, path).unwrap_or_default())?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(most).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let Ok(bytes) = read() else {
        return (Vec::new(), offset);
    };
    let Some(end) = bytes.iter().rposition(|b| *b == b'\n') else {
        return (Vec::new(), offset);
    };
    let text = String::from_utf8_lossy(&bytes[..end]);
    let lines = text.lines().filter_map(Line::parse).collect();
    (lines, offset + end as u64 + 1)
}

// ---------------------------------------------------------------- lines

/// A line of sshd's.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    /// None when the line does not say it fully (a syslog date without year).
    at: Option<DateTime<Utc>>,
    pid: u32,
    said: Said,
}

impl Line {
    /// A line of the journal (`1765530000.123456 host sshd[42]: …`) or of a
    /// syslog file (`2025-12-12T09:00:00.123456+00:00 host sshd[42]: …`, or
    /// `Dec 12 09:00:00 host sshd[42]: …`); none for another program's, or
    /// a line that says nothing of an attempt.
    fn parse(text: &str) -> Option<Self> {
        let (start, rest) = ["sshd[", "sshd-session["].iter().find_map(|tag| {
            let at = text.find(&format!(" {tag}"))?;
            Some((&text[..at], &text[at + 1 + tag.len()..]))
        })?;
        let (pid, message) = rest.split_once("]: ")?;
        let said = Said::parse(message)?;
        let first = start.split(' ').next().unwrap_or_default();
        let at = unix_time(first).or_else(|| {
            DateTime::parse_from_rfc3339(first)
                .ok()
                .map(|t| t.with_timezone(&Utc))
        });
        Some(Self {
            at,
            pid: pid.parse().ok()?,
            said,
        })
    }
}

/// `1765530000.123456`: seconds since the epoch, with microseconds.
fn unix_time(text: &str) -> Option<DateTime<Utc>> {
    let (seconds, fraction) = text.split_once('.')?;
    if seconds.len() < 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = fraction.get(..fraction.len().min(9))?;
    let nanos = format!("{digits:0<9}").parse().ok()?;
    DateTime::from_timestamp(seconds.parse().ok()?, nanos)
}

/// What a line of sshd's says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    /// A wrong password, or an unknown username.
    Attempt {
        kind: AttackKind,
        address: IpAddr,
        username: Option<String>,
    },
    /// The connection closed, or was dropped, before signing in.
    Closed {
        address: IpAddr,
        username: Option<String>,
    },
    /// sshd refused a connection from an address it penalizes (OpenSSH
    /// 9.8+): logged by its listener, whose pid is every such line's.
    Dropped { address: IpAddr },
    /// The connection's attempt is told by another of its lines, or it
    /// signed in: its later lines do not count.
    Settled,
}

impl Said {
    fn parse(message: &str) -> Option<Self> {
        let message = message.trim_end();
        if let Some(rest) = message.strip_prefix("Failed password for ") {
            if rest.starts_with("invalid user ") {
                return Some(Self::Settled);
            }
            let (username, from) = rest.rsplit_once(" from ")?;
            return Some(Self::Attempt {
                kind: AttackKind::SshPassword,
                address: address(from.split(' ').next()?)?,
                username: Some(username.to_owned()),
            });
        }
        if let Some(rest) = message.strip_prefix("Invalid user ") {
            let (username, from) = rest.rsplit_once("from ")?;
            return Some(Self::Attempt {
                kind: AttackKind::SshInvalidUser,
                address: address(from.split(' ').next()?)?,
                username: Some(username.trim().to_owned()).filter(|u| !u.is_empty()),
            });
        }
        if message.starts_with("Accepted ") {
            return Some(Self::Settled);
        }
        if let Some(rest) = message.strip_prefix("drop connection #") {
            let (_, from) = rest.split_once(" from ")?;
            let peer = from.split(' ').next()?;
            let host = peer.rsplit_once(':').map_or(peer, |(host, _)| host);
            return Some(Self::Dropped {
                address: address(host)?,
            });
        }
        let closed = message.ends_with("[preauth]")
            || [
                "Timeout before authentication for ",
                "banner exchange: Connection from ",
                "Unable to negotiate with ",
                "Connection closed by ",
                "Connection reset by ",
            ]
            .iter()
            .any(|p| message.starts_with(p));
        if !closed {
            return None;
        }
        // The address is the word before `port`, a username the words
        // between `user` and it.
        let words: Vec<&str> = message.split(' ').collect();
        let at = words.iter().position(|w| *w == "port")?.checked_sub(1)?;
        let address = address(words[at])?;
        let username = words[..at]
            .iter()
            .position(|w| *w == "user")
            .map(|u| words[u + 1..at].join(" "))
            .filter(|u| !u.is_empty());
        Some(Self::Closed { address, username })
    }
}

/// The connections whose attempt is told, by pid.
#[derive(Default)]
struct Connections {
    settled: HashSet<u32>,
    order: VecDeque<u32>,
}

impl Connections {
    fn settle(&mut self, pid: u32) -> bool {
        if !self.settled.insert(pid) {
            return false;
        }
        self.order.push_back(pid);
        if self.order.len() > MOST_PIDS
            && let Some(old) = self.order.pop_front()
        {
            self.settled.remove(&old);
        }
        true
    }

    /// The event a line tells, if it counts.
    fn event(&mut self, line: &Line, now: DateTime<Utc>) -> Option<Read> {
        let read = |kind, address, username: &Option<String>| Read {
            at: line.at.unwrap_or(now),
            kind,
            address,
            username: username.clone(),
            path: None,
            host: None,
            count: 1,
        };
        match &line.said {
            Said::Attempt {
                kind,
                address,
                username,
            } => {
                self.settle(line.pid);
                Some(read(*kind, *address, username))
            }
            Said::Closed { address, username } => self
                .settle(line.pid)
                .then(|| read(AttackKind::SshPreauth, *address, username)),
            Said::Dropped { address } => Some(read(AttackKind::SshPreauth, *address, &None)),
            Said::Settled => {
                self.settle(line.pid);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_765_530_000 + seconds, 0).unwrap()
    }

    /// The events of `lines`, as `kind address username`.
    fn events(lines: &str) -> Vec<String> {
        let mut connections = Connections::default();
        lines
            .lines()
            .filter_map(Line::parse)
            .filter_map(|l| connections.event(&l, at(0)))
            .map(|r| {
                format!(
                    "{} {} {}",
                    r.kind.as_str(),
                    r.address,
                    r.username.unwrap_or_else(|| "-".into())
                )
            })
            .collect()
    }

    #[test]
    fn counts_wrong_passwords_and_unknown_users_once_per_line() {
        let log = "\
1765530001.000001 web-01 sshd[101]: Invalid user admin from 203.0.113.7 port 50122
1765530001.000002 web-01 sshd[101]: pam_unix(sshd:auth): check pass; user unknown
1765530001.000003 web-01 sshd[101]: Failed password for invalid user admin from 203.0.113.7 port 50122 ssh2
1765530001.000004 web-01 sshd[101]: Connection closed by invalid user admin 203.0.113.7 port 50122 [preauth]
1765530002.000001 web-01 sshd[102]: Failed password for root from 198.51.100.4 port 40022 ssh2
1765530002.000002 web-01 sshd[102]: Failed password for root from 198.51.100.4 port 40022 ssh2
1765530002.000003 web-01 sshd[102]: error: maximum authentication attempts exceeded for root from 198.51.100.4 port 40022 ssh2 [preauth]
1765530002.000004 web-01 sshd[102]: Disconnecting authenticating user root 198.51.100.4 port 40022: Too many authentication failures [preauth]
1765530003.000001 web-01 sshd-session[103]: Invalid user  from 2001:db8::7 port 6000
1765530004.000001 web-01 sshd[104]: Failed password for jean pierre from ::ffff:192.0.2.9 port 22 ssh2
";
        assert_eq!(
            events(log),
            [
                "ssh_invalid_user 203.0.113.7 admin",
                "ssh_password 198.51.100.4 root",
                "ssh_password 198.51.100.4 root",
                "ssh_invalid_user 2001:db8::7 -",
                "ssh_password 192.0.2.9 jean pierre",
            ]
        );
    }

    #[test]
    fn counts_a_connection_closed_before_any_attempt_once() {
        let log = "\
1765530001.1 web-01 sshd[201]: Received disconnect from 203.0.113.7 port 50122:11: Bye Bye [preauth]
1765530001.2 web-01 sshd[201]: Disconnected from 203.0.113.7 port 50122 [preauth]
1765530002.1 web-01 sshd[202]: Connection closed by authenticating user git 198.51.100.4 port 40022 [preauth]
1765530003.1 web-01 sshd[203]: banner exchange: Connection from 192.0.2.1 port 59000: invalid format
1765530004.1 web-01 sshd[204]: kex_exchange_identification: Connection closed by remote host
1765530004.2 web-01 sshd[204]: Connection closed by 192.0.2.2 port 59001
1765530005.1 web-01 sshd[205]: Timeout before authentication for 192.0.2.3 port 59002
1765530006.1 web-01 sshd[206]: Unable to negotiate with 192.0.2.4 port 59003: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]
1765530007.1 web-01 sshd[1]: drop connection #3 from [192.0.2.5]:59004 on [198.51.100.1]:22 penalty: failed authentication
1765530007.2 web-01 sshd[1]: drop connection #4 from [2001:db8::5]:59005 on [2001:db8::1]:22 penalty: failed authentication
";
        assert_eq!(
            events(log),
            [
                "ssh_preauth 203.0.113.7 -",
                "ssh_preauth 198.51.100.4 git",
                "ssh_preauth 192.0.2.1 -",
                "ssh_preauth 192.0.2.2 -",
                "ssh_preauth 192.0.2.3 -",
                "ssh_preauth 192.0.2.4 -",
                "ssh_preauth 192.0.2.5 -",
                "ssh_preauth 2001:db8::5 -",
            ]
        );
    }

    #[test]
    fn nothing_counts_after_a_sign_in() {
        let log = "\
1765530001.1 web-01 sshd[301]: Failed publickey for pol from 203.0.113.7 port 50122 ssh2: ED25519 SHA256:abc
1765530001.2 web-01 sshd[301]: Accepted publickey for pol from 203.0.113.7 port 50122 ssh2: ED25519 SHA256:def
1765530001.3 web-01 sshd[301]: pam_unix(sshd:session): session opened for user pol(uid=1000) by (uid=0)
1765530900.1 web-01 sshd[301]: Received disconnect from 203.0.113.7 port 50122:11: disconnected by user
1765530900.2 web-01 sshd[301]: Disconnected from user pol 203.0.113.7 port 50122
1765530900.3 web-01 sshd[301]: Connection closed by 203.0.113.7 port 50122
1765530900.4 web-01 systemd[1]: ssh.service: Deactivated successfully.
";
        assert!(events(log).is_empty(), "{:?}", events(log));
    }

    #[test]
    fn reads_the_times_of_each_format() {
        let journal =
            Line::parse("1765530001.250000 web-01 sshd[7]: Invalid user a from 192.0.2.1 port 1")
                .unwrap();
        assert_eq!(
            journal.at,
            DateTime::from_timestamp(1_765_530_001, 250_000_000)
        );
        let rfc = Line::parse(
            "2025-12-12T10:00:01.000000+01:00 web-01 sshd[7]: Invalid user a from 192.0.2.1 port 1",
        )
        .unwrap();
        assert_eq!(rfc.at, Some(at(1)));
        let classic =
            Line::parse("Dec 12 09:00:01 web-01 sshd[7]: Invalid user a from 192.0.2.1 port 1")
                .unwrap();
        assert_eq!(classic.at, None, "no year: the time it is read");
        assert_eq!(classic.pid, 7);
        assert!(
            Line::parse("Dec 12 09:00:01 web-01 sudo[7]: Invalid user a from 192.0.2.1 port 1")
                .is_none()
        );
    }

    #[test]
    fn reads_the_journals_cursor() {
        let output = "\
1765530001.1 web-01 sshd[1]: Invalid user a from 192.0.2.1 port 1
-- cursor: s=0123;i=42;b=abc
";
        let (lines, cursor) = journal_lines(output);
        assert_eq!(lines.len(), 1);
        assert_eq!(cursor, Some("s=0123;i=42;b=abc"));
        assert_eq!(journal_lines("").1, None);
    }

    #[test]
    fn reads_a_file_from_where_it_stopped_and_follows_its_rotation() {
        let root = std::env::temp_dir().join(format!("hinoko-ssh-{}", std::process::id()));
        let dir = root.join("var/log");
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("auth.log");
        let line = |user: &str| {
            format!("Dec 12 09:00:01 web-01 sshd[7]: Invalid user {user} from 192.0.2.1 port 1\n")
        };
        std::fs::write(&log, line("before")).unwrap();

        let mut reader = Reader::new(at(0));
        let read = |reader: &mut Reader| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(reader.read(&root, at(0)))
                .into_iter()
                .map(|r| r.username.unwrap_or_default())
                .collect::<Vec<_>>()
        };
        // Without a journal, the file is read from its end.
        reader.source = find_file(&root).unwrap();
        assert_eq!(
            reader.log(),
            SshLog::File {
                path: "/var/log/auth.log".into()
            }
        );
        assert!(read(&mut reader).is_empty(), "what came before is not told");

        let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut file, line("one").as_bytes()).unwrap();
        // A line still being written waits for its end.
        std::io::Write::write_all(
            &mut file,
            b"Dec 12 09:00:02 web-01 sshd[8]: Invalid user tw",
        )
        .unwrap();
        assert_eq!(read(&mut reader), ["one"]);
        std::io::Write::write_all(&mut file, b"o from 192.0.2.1 port 1\n").unwrap();
        drop(file);
        assert_eq!(read(&mut reader), ["two"]);
        assert!(read(&mut reader).is_empty(), "never read twice");

        #[cfg(unix)]
        {
            let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            std::io::Write::write_all(&mut file, line("three").as_bytes()).unwrap();
            drop(file);
            std::fs::rename(&log, dir.join("auth.log.1")).unwrap();
            std::fs::write(&log, line("four")).unwrap();
            assert_eq!(read(&mut reader), ["three", "four"]);
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
