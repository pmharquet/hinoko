//! Runs a project's deployment commands on the server and streams their output.
//!
//! In a container (`HINOKO_HOST_ROOT` other than `/`) the commands run in a
//! `chroot` into the server's root, as root: `docker compose` and the rest see
//! the server's own paths and tools, not the agent's container. Setting
//! `HINOKO_DEPLOY_CHROOT=false` runs them in the agent's own system instead
//! (the development stack, whose "server" is a bare volume).

#[cfg(unix)]
use std::collections::HashSet;
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use hinoko_protocol::{AgentError, AgentMessage, AgentReply, CommandFailure, MAX_DEPLOYMENT_LOG};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    sync::mpsc,
    time::Instant,
};
use uuid::Uuid;

use crate::files::{Failure, HostFs};
#[cfg(unix)]
use crate::procfs;

/// What the hub's deployments run with.
const LIMITS: Limits = Limits {
    command: Duration::from_secs(30 * 60),
    grace: Duration::from_secs(10),
    drain: Duration::from_secs(3),
};
/// How often output is sent to the hub while a command runs.
const FLUSH_EVERY: Duration = Duration::from_millis(300);
/// Messages of deployment output waiting for the hub, all deployments together.
pub const OUTPUT_QUEUE: usize = 16;
/// Reads of a command's output waiting to be gathered.
const CHUNK_QUEUE: usize = 8;
/// Output gathered past which it is sent without waiting for the next flush.
const MAX_PENDING: usize = 64 * 1024;
/// Runs the command in the project folder; `$1` is the folder, `$2` the command,
/// so neither needs quoting.
const SCRIPT: &str = r#"cd -- "$1" && eval "$2""#;
/// The PATH a login shell starts from, before the server's profile extends it.
pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// How long each step of a command may take.
#[derive(Clone, Copy)]
struct Limits {
    /// Longest a single command may run.
    command: Duration,
    /// What a command past it has to end once asked, before it is killed.
    grace: Duration,
    /// How long the output is still read once the shell has ended, while a
    /// process it left in the background holds it.
    drain: Duration,
}

/// What the running deployments, version switches, backups and restores hold on
/// the server, across connections to the hub: all go on when the connection
/// ends.
#[derive(Clone, Default)]
pub struct Deployments(Arc<Mutex<Vec<Held>>>);

/// What a running task holds, free again when dropped. Taken before anything is
/// read or written, and refused rather than waited for: two tasks never wait
/// for each other.
pub struct Claim {
    running: Arc<Mutex<Vec<Held>>>,
    id: Uuid,
    hold: Hold,
}

/// A place a claim holds.
struct Held {
    claim: Uuid,
    place: Place,
    hold: Hold,
}

#[derive(PartialEq, Eq)]
enum Place {
    /// A folder seen from the agent.
    Folder(PathBuf),
    /// A Docker volume by its name, which it has before it is created.
    Volume(String),
}

/// What a claim lets others do in its folders.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// A deployment or a version switch: one at a time in a folder.
    Runs,
    /// A backup: anything but a restore goes on meanwhile.
    Reads,
    /// A restore, which replaces its folders with all that is inside: nothing
    /// else there, in a folder inside them or in one they are part of.
    Replaces,
}

impl Deployments {
    /// Takes `dir`, a folder seen from the agent, for a deployment or a
    /// version switch, unless one runs there or a restore replaces it.
    pub fn claim(&self, dir: &Path) -> Result<Claim, Failure> {
        self.take(dir, Hold::Runs)
    }

    /// Takes `dir` for a backup, unless a restore replaces it, a folder inside
    /// it or one it is part of.
    pub fn claim_read(&self, dir: &Path) -> Result<Claim, Failure> {
        self.take(dir, Hold::Reads)
    }

    /// Takes `dir` for a restore, unless anything runs there, in a folder
    /// inside it or in one it is part of.
    pub fn claim_whole(&self, dir: &Path) -> Result<Claim, Failure> {
        self.take(dir, Hold::Replaces)
    }

    fn take(&self, dir: &Path, hold: Hold) -> Result<Claim, Failure> {
        let claim = Claim {
            running: self.0.clone(),
            id: Uuid::new_v4(),
            hold,
        };
        claim.add_folders([dir])?;
        Ok(claim)
    }
}

impl Claim {
    /// Takes `dirs` too, all or none, on the same terms.
    pub fn add_folders<'a>(&self, dirs: impl IntoIterator<Item = &'a Path>) -> Result<(), Failure> {
        self.add(dirs.into_iter().flat_map(names).map(Place::Folder))
    }

    /// Takes the Docker volumes `names` too, all or none, on the same terms.
    pub fn add_volumes<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Result<(), Failure> {
        self.add(names.into_iter().map(|name| Place::Volume(name.to_owned())))
    }

    fn add(&self, places: impl Iterator<Item = Place>) -> Result<(), Failure> {
        let places: Vec<Place> = places.collect();
        let mut running = self.running.lock().expect("deployments lock poisoned");
        let blocking = running.iter().find(|held| {
            held.claim != self.id
                && places
                    .iter()
                    .any(|place| collide((place, self.hold), (&held.place, held.hold)))
        });
        if let Some(held) = blocking {
            return Err(match held.hold {
                Hold::Reads => Failure::new(
                    AgentError::BackupRunning,
                    "a backup still reads this folder, one inside it, one around it or one of its volumes",
                ),
                Hold::Runs | Hold::Replaces => Failure::new(
                    AgentError::DeployRunning,
                    "an earlier deployment, version switch or restore still runs in this folder or on one of its volumes",
                ),
            });
        }
        running.extend(places.into_iter().map(|place| Held {
            claim: self.id,
            place,
            hold: self.hold,
        }));
        Ok(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.running
            .lock()
            .expect("deployments lock poisoned")
            .retain(|held| held.claim != self.id);
    }
}

/// Whether two tasks can't hold these places together.
fn collide((one, hold): (&Place, Hold), (other, other_hold): (&Place, Hold)) -> bool {
    match (hold, other_hold) {
        (Hold::Replaces, _) | (_, Hold::Replaces) => match (one, other) {
            (Place::Folder(one), Place::Folder(other)) => nested(one, other),
            _ => one == other,
        },
        (Hold::Runs, Hold::Runs) => one == other,
        _ => false,
    }
}

/// Whether one of the two folders is the other, or inside it.
fn nested(one: &Path, other: &Path) -> bool {
    one.starts_with(other) || other.starts_with(one)
}

/// `dir` with its links followed, one name for every spelling of a folder, and
/// as asked, which stays the same when a command changes one of the links.
fn names(dir: &Path) -> [PathBuf; 2] {
    // The folder itself may be gone, which a restore puts back.
    let real = dir.ancestors().find_map(|above| {
        let real = std::fs::canonicalize(above).ok()?;
        Some(real.join(dir.strip_prefix(above).ok()?))
    });
    [real.unwrap_or_else(|| dir.to_owned()), dir.to_owned()]
}

/// The hub's `Deploy` request: runs the commands, its output sent on `out`.
pub async fn answer(
    fs: &HostFs,
    deployments: &Deployments,
    deployment: Uuid,
    path: &str,
    commands: &[String],
    out: &mpsc::Sender<AgentMessage>,
) -> AgentReply {
    run(fs, deployments, LIMITS, deployment, path, commands, out)
        .await
        .map_or_else(
            |Failure { code, message }| AgentReply::Error { code, message },
            |failed| AgentReply::Deployed { failed },
        )
}

async fn run(
    fs: &HostFs,
    deployments: &Deployments,
    limits: Limits,
    deployment: Uuid,
    path: &str,
    commands: &[String],
    out: &mpsc::Sender<AgentMessage>,
) -> Result<Option<CommandFailure>, Failure> {
    let dir = fs.resolve(path)?;
    if !dir.is_dir() {
        return Err(Failure::new(
            AgentError::NotFound,
            format!("{path} does not exist"),
        ));
    }
    // An AI agent writes there: nothing runs there as root.
    crate::workspaces::refuse_inside(fs, &dir)?;
    let _claim = deployments.claim(&dir)?;
    let mut output = Output {
        deployment,
        out,
        sent: 0,
    };
    // In the chroot the server's own path, otherwise the agent's view of it.
    let chroot = use_chroot(fs.root());
    let workdir = if chroot {
        path.to_owned()
    } else {
        dir.to_string_lossy().into_owned()
    };
    for (index, command) in commands.iter().enumerate() {
        output.send(format!("$ {command}\n")).await;
        let root = chroot.then_some(fs.root());
        let exit = run_one(root, limits, &workdir, command, &mut output).await?;
        if exit != Some(0) {
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            return Ok(Some(CommandFailure {
                command: index,
                exit_code: exit,
            }));
        }
    }
    Ok(None)
}

/// A deployment's output on its way to the hub: waits while the hub is behind,
/// and stops once past what the hub keeps.
struct Output<'a> {
    deployment: Uuid,
    out: &'a mpsc::Sender<AgentMessage>,
    /// Bytes sent so far.
    sent: usize,
}

impl Output<'_> {
    async fn send(&mut self, text: String) {
        // The text that went past the cap tells the hub the log was cut.
        if self.sent > MAX_DEPLOYMENT_LOG {
            return;
        }
        self.sent += text.len();
        let message = AgentMessage::DeployLog {
            deployment: self.deployment,
            text,
        };
        let _ = self.out.send(message).await;
    }
}

/// Whether commands (and terminals) run in a chroot into the server's root.
pub fn use_chroot(root: &Path) -> bool {
    crate::settings::is_on("HINOKO_DEPLOY_CHROOT") && root != Path::new("/")
}

/// The agent's settings and credentials, kept from the commands and shells it runs.
pub fn is_secret(name: &str) -> bool {
    name.starts_with("HINOKO_") || name == "DATABASE_URL"
}

/// A command's shell. It leads a session, which what it starts belongs to: all
/// of it is killed when this is dropped before the shell has ended. Its process
/// group alone would leave out what makes one of its own, such as `timeout`.
struct Shell(Child);

impl Shell {
    /// Asks the whole session to end, then kills what is left after `grace`.
    async fn stop(&mut self, grace: Duration) {
        self.signal(false);
        // The shell is not waited for meanwhile, even when it ends: the session
        // keeps its id until then.
        tokio::time::sleep(grace).await;
        self.signal(true);
        let _ = self.0.wait().await;
    }

    /// Asks every process group of the session to end, or kills them. Nothing
    /// once the shell was waited for: what it left in the background goes on.
    fn signal(&mut self, kill: bool) {
        #[cfg(unix)]
        if let Some(session) = self.0.id().and_then(|id| i32::try_from(id).ok()) {
            let signal = if kill { libc::SIGKILL } else { libc::SIGTERM };
            let mut reached = HashSet::new();
            loop {
                let mut groups = procfs::groups(Path::new(procfs::PROC), session);
                // The shell's own, where there is no `/proc` to read.
                groups.insert(session);
                groups.retain(|group| reached.insert(*group));
                for group in &groups {
                    // SAFETY: `killpg` only sends a signal, to a group of the
                    // shell's own session.
                    unsafe { libc::killpg(*group, signal) };
                }
                // Killed until no group is left that was made meanwhile. Asked
                // once: what cleans up may start others, which are to be left.
                if groups.is_empty() || !kill {
                    break;
                }
            }
        }
        #[cfg(not(unix))]
        if kill {
            let _ = self.0.start_kill();
        }
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        self.signal(true);
    }
}

/// One command, in `chroot` when given; its exit code, none when it was stopped.
async fn run_one(
    chroot: Option<&Path>,
    limits: Limits,
    path: &str,
    command: &str,
    output: &mut Output<'_>,
) -> Result<Option<i32>, Failure> {
    // On the server, a login shell builds root's usual environment from a clean one
    // (its profile adds tools such as ~/.cargo/bin). In the agent's container, the
    // agent's own environment (toolchains set by the image), less its secrets.
    let mut cmd = if let Some(root) = chroot {
        let mut cmd = Command::new("chroot");
        cmd.args([root.as_os_str(), "/bin/sh".as_ref(), "-l".as_ref()]);
        cmd.env_clear().env("PATH", PATH);
        cmd
    } else {
        let mut cmd = Command::new("/bin/sh");
        for (name, _) in std::env::vars_os() {
            if is_secret(&name.to_string_lossy()) {
                cmd.env_remove(name);
            }
        }
        cmd
    };
    cmd.args(["-c", SCRIPT, "sh", path, command])
        .env("HOME", "/root")
        .env("LANG", "C.UTF-8")
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: between the fork and the exec, only `setsid` and the read of its
    // error run, which are both allowed there.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| match libc::setsid() {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Failure::new(AgentError::Other, format!("cannot run the command: {e}")))?;

    // Both streams go to one log, in arrival order. While the hub is behind,
    // they are not read: the command waits instead of the agent piling up output.
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CHUNK_QUEUE);
    for stream in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncRead + Send + Unpin>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncRead + Send + Unpin>),
    ]
    .into_iter()
    .flatten()
    {
        tokio::spawn(forward(stream, tx.clone()));
    }
    drop(tx);

    let mut shell = Shell(child);
    let mut pending = Vec::new();
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    // The command's limit, then, once its shell has ended, its output's.
    let limit = tokio::time::sleep(limits.command);
    tokio::pin!(limit);
    let (mut running, mut open) = (true, true);
    let (mut code, mut stopped) = (None, false);
    while running || open {
        let due = tokio::select! {
            chunk = rx.recv(), if open => {
                open = chunk.is_some();
                pending.extend(chunk.unwrap_or_default());
                pending.len() >= MAX_PENDING
            }
            _ = tick.tick() => true,
            status = shell.0.wait(), if running => {
                code = status.ok().and_then(|s| s.code());
                running = false;
                limit.as_mut().reset(Instant::now() + limits.drain);
                false
            }
            () = &mut limit => {
                if !running {
                    break;
                }
                shell.stop(limits.grace).await;
                (running, stopped) = (false, true);
                limit.as_mut().reset(Instant::now() + limits.drain);
                false
            }
        };
        if due {
            let since = Instant::now();
            flush(&mut pending, output, false).await;
            // Time spent waiting for the hub is not time spent reading.
            if !running {
                let later = limit.deadline() + since.elapsed();
                limit.as_mut().reset(later);
            }
        }
    }
    flush(&mut pending, output, true).await;
    if stopped {
        let minutes = limits.command.as_secs() / 60;
        output
            .send(format!("\n[stopped after {minutes} min]\n"))
            .await;
    }
    Ok(code)
}

/// Passes `stream` on until it ends. Read on once nobody receives it: a
/// process left in the background would end writing to a closed pipe.
async fn forward(mut stream: impl AsyncRead + Unpin, tx: mpsc::Sender<Vec<u8>>) {
    let mut buf = vec![0; 8192];
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let _ = tx.send(buf[..n].to_vec()).await;
    }
}

/// Sends what is pending; keeps an incomplete UTF-8 character for later
/// unless this is the end.
async fn flush(pending: &mut Vec<u8>, output: &mut Output<'_>, end: bool) {
    if let Some(text) = take_complete(pending, end) {
        output.send(text).await;
    }
}

/// What is pending, less an incomplete UTF-8 character at its end unless this
/// is the end; none when there is nothing to send.
fn take_complete(pending: &mut Vec<u8>, end: bool) -> Option<String> {
    let complete = match std::str::from_utf8(pending) {
        Ok(_) => pending.len(),
        Err(e) if e.error_len().is_none() && !end => e.valid_up_to(),
        Err(_) => pending.len(),
    };
    if complete == 0 {
        return None;
    }
    let rest = pending.split_off(complete);
    let text = String::from_utf8_lossy(pending).into_owned();
    *pending = rest;
    Some(text)
}

#[cfg(test)]
mod tests;
