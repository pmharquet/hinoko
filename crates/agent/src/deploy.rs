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
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Mutex,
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

/// The folders where a deployment's commands, a version switch or a restore
/// run, across connections to the hub: all go on when the connection ends.
/// Each with whether it is taken with all that is inside.
#[derive(Default)]
pub struct Deployments(Mutex<HashMap<PathBuf, bool>>);

/// The folder of a running deployment, version switch or restore, free again
/// when dropped.
pub struct Claim<'a> {
    deployments: &'a Deployments,
    names: [PathBuf; 2],
}

impl Deployments {
    /// Takes `dir`, a folder seen from the agent, for a deployment or a
    /// version switch, unless one runs there or a restore replaces it.
    pub fn claim(&self, dir: &Path) -> Result<Claim<'_>, Failure> {
        self.take(dir, false)
    }

    /// Takes `dir` for a restore, which replaces it with all that is inside:
    /// nothing may run there, in a folder inside it or in one it is part of.
    pub fn claim_whole(&self, dir: &Path) -> Result<Claim<'_>, Failure> {
        self.take(dir, true)
    }

    fn take(&self, dir: &Path, whole: bool) -> Result<Claim<'_>, Failure> {
        let names = names(dir);
        let mut running = self.0.lock().expect("deployments lock poisoned");
        let taken = names.iter().any(|name| {
            running.iter().any(|(other, other_whole)| {
                let nested = name.starts_with(other) || other.starts_with(name);
                name == other || (nested && (whole || *other_whole))
            })
        });
        if taken {
            return Err(Failure::new(
                AgentError::DeployRunning,
                "an earlier deployment, version switch or restore still runs in this folder",
            ));
        }
        running.extend(names.clone().map(|name| (name, whole)));
        Ok(Claim {
            deployments: self,
            names,
        })
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut running = self
            .deployments
            .0
            .lock()
            .expect("deployments lock poisoned");
        for name in &self.names {
            running.remove(name);
        }
    }
}

/// `dir` with its links followed, one name for every spelling of a folder, and
/// as asked, which stays the same when a command changes one of the links.
fn names(dir: &Path) -> [PathBuf; 2] {
    let real = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned());
    [real, dir.to_owned()]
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
mod tests {
    use super::*;

    #[test]
    fn keeps_the_agent_s_secrets_from_commands() {
        assert!(is_secret("HINOKO_TOKEN"));
        assert!(is_secret("DATABASE_URL"));
        assert!(!is_secret("CARGO_HOME"));
        assert!(!is_secret("PATH"));
    }

    #[test]
    fn keeps_split_characters_whole() {
        let mut pending = "é".as_bytes()[..1].to_vec();
        assert_eq!(take_complete(&mut pending, false), None);
        pending.push("é".as_bytes()[1]);
        pending.extend_from_slice(b"!");
        assert_eq!(take_complete(&mut pending, false).as_deref(), Some("é!"));
        assert!(pending.is_empty());
        assert_eq!(take_complete(&mut pending, true), None);
    }

    #[tokio::test]
    async fn stops_sending_once_past_what_the_hub_keeps() {
        let (out, mut rx) = mpsc::channel(OUTPUT_QUEUE);
        let mut output = Output {
            deployment: Uuid::nil(),
            out: &out,
            sent: 0,
        };
        output.send("a".repeat(MAX_DEPLOYMENT_LOG)).await;
        // Exactly full: the hub cannot tell yet whether more came.
        output.send("b".into()).await;
        output.send("c".into()).await;
        drop(out);
        let mut texts = Vec::new();
        while let Some(AgentMessage::DeployLog { text, .. }) = rx.recv().await {
            texts.push(text);
        }
        assert_eq!(texts.len(), 2);
        assert_eq!(texts[1], "b");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn waits_while_the_hub_is_behind() {
        let fs = HostFs::new("/".into());
        // Room for one message: the hub reads nothing for now.
        let (out, mut rx) = mpsc::channel(1);
        let commands = ["head -c 5000000 /dev/zero | tr '\\0' a; echo; echo done".to_owned()];
        let deploy = tokio::spawn(async move {
            let dir = std::env::temp_dir();
            let dir = dir.to_str().unwrap();
            let deployments = Deployments::default();
            run(&fs, &deployments, LIMITS, Uuid::nil(), dir, &commands, &out).await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!deploy.is_finished(), "the command did not wait");

        let (mut sent, mut largest) = (0, 0);
        while let Some(AgentMessage::DeployLog { text, .. }) = rx.recv().await {
            sent += text.len();
            largest = largest.max(text.len());
        }
        assert_eq!(deploy.await.unwrap().unwrap(), None);
        // Just past the cap, then nothing; in bounded messages.
        assert!(sent > MAX_DEPLOYMENT_LOG && sent <= MAX_DEPLOYMENT_LOG + largest);
        assert!(largest < MAX_PENDING + 8192);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_commands_until_one_fails() {
        let dir = std::env::temp_dir().join(format!("hinoko-deploy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fs = HostFs::new("/".into());
        let (out, mut rx) = mpsc::channel(OUTPUT_QUEUE);
        let commands = ["echo one", "pwd; echo two >&2", "exit 3", "echo never"].map(String::from);
        let path = dir.to_str().unwrap();
        let deployments = Deployments::default();
        let failed = run(
            &fs,
            &deployments,
            LIMITS,
            Uuid::nil(),
            path,
            &commands,
            &out,
        )
        .await
        .unwrap();
        assert_eq!(
            failed,
            Some(CommandFailure {
                command: 2,
                exit_code: Some(3)
            })
        );
        drop(out);
        let mut log = String::new();
        while let Some(AgentMessage::DeployLog { text, .. }) = rx.recv().await {
            log.push_str(&text);
        }
        assert!(log.starts_with("$ echo one\none\n$ pwd; echo two >&2\n"));
        assert!(log.contains(dir.to_str().unwrap()) && log.contains("two\n"));
        assert!(log.ends_with("$ exit 3\n") && !log.contains("never"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_is_free_again_even_after_a_panic() {
        let dir = std::env::temp_dir();
        let deployments = Deployments::default();
        let refused = |dir: &Path| {
            let claim = deployments.claim(dir);
            claim.is_err_and(|failure| failure.code == AgentError::DeployRunning)
        };
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _claim = deployments.claim(&dir);
            assert!(refused(&dir));
            // Another spelling, and another folder.
            assert!(refused(&dir.join(".")));
            assert!(!refused(&dir.join("other")));
            panic!("expected by the test");
        }));
        let message = panicked.unwrap_err();
        assert_eq!(message.downcast_ref(), Some(&"expected by the test"));
        assert!(!refused(&dir));
    }

    #[test]
    fn a_restore_takes_what_is_inside_its_folder_too() {
        let deployments = Deployments::default();
        let [srv, app, api, other] = ["/srv", "/srv/app", "/srv/app/api", "/srv/app2"]
            .map(|path| std::env::temp_dir().join(&path[1..]));
        {
            let _restore = deployments.claim_whole(&app).unwrap();
            for dir in [&srv, &app, &api] {
                assert!(deployments.claim(dir).is_err(), "{}", dir.display());
                assert!(deployments.claim_whole(dir).is_err(), "{}", dir.display());
            }
            assert!(deployments.claim(&other).is_ok());
            assert!(deployments.claim_whole(&other).is_ok());
        }
        for running in [&srv, &app, &api] {
            let _deployment = deployments.claim(running).unwrap();
            assert!(deployments.claim_whole(&app).is_err());
        }
        // Two deployments, one in a folder of the other's, still run together.
        let _outer = deployments.claim(&app).unwrap();
        assert!(deployments.claim(&api).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn one_deployment_runs_in_a_folder_whatever_ends_it() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("hinoko-claim-{}", Uuid::new_v4()));
        for name in ["one", "two"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        symlink("one", root.join("current")).unwrap();
        let deployments = std::sync::Arc::new(Deployments::default());
        // The connection that asked is gone: nothing reads the output.
        let deploy = |name: &str, limits: Limits, command: &str| {
            let deployments = deployments.clone();
            let (dir, commands) = (root.join(name), [command.to_owned()]);
            async move {
                let (out, _) = mpsc::channel(OUTPUT_QUEUE);
                let fs = HostFs::new("/".into());
                let dir = dir.to_str().unwrap();
                run(&fs, &deployments, limits, Uuid::nil(), dir, &commands, &out)
                    .await
                    .map(|failed| failed.map(|failure| failure.exit_code))
                    .map_err(|failure| failure.code)
            }
        };
        let started = async || {
            while deployments.claim(&root.join("current")).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };

        // The first one switches the link it was asked through.
        let switch = "ln -sfn two ../current; until [ -e go ]; do sleep 0.05; done";
        let first = tokio::spawn(deploy("current", LIMITS, switch));
        started().await;
        while std::fs::read_link(root.join("current")).unwrap() != Path::new("two") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for name in ["current", "one"] {
            let second = deploy(name, LIMITS, "true").await;
            assert_eq!(second, Err(AgentError::DeployRunning), "{name}");
        }
        assert_eq!(deploy("two", LIMITS, "true").await, Ok(None));
        std::fs::write(root.join("one/go"), "").unwrap();
        assert_eq!(first.await.unwrap(), Ok(None));

        // Free again, after a failure, a command stopped, and a dropped one.
        let failed = deploy("current", LIMITS, "exit 3").await;
        assert_eq!(failed, Ok(Some(Some(3))));
        let short = Limits {
            command: Duration::from_millis(100),
            grace: Duration::from_millis(50),
            ..LIMITS
        };
        let stopped = deploy("current", short, "sleep 20").await;
        assert_eq!(stopped, Ok(Some(None)));
        let dropped = tokio::spawn(deploy("current", LIMITS, "sleep 20"));
        started().await;
        dropped.abort();
        assert!(dropped.await.unwrap_err().is_cancelled());
        assert_eq!(deploy("current", LIMITS, "true").await, Ok(None));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// What commands start, and what ends with them.
    #[cfg(target_os = "linux")]
    mod sessions {
        use std::path::PathBuf;

        use super::*;

        /// Writes to its output and to the file `beats` for some 20 seconds,
        /// or until its output is closed.
        const BEAT: &str =
            "for i in $(seq 400); do sleep 0.05; echo beat; echo >> beats; done 2>/dev/null";

        /// Beats in the background after `setup`, twice: in the command's folder
        /// `plain`, and in `timed` under `timeout`, which moves what it runs to
        /// a process group of its own.
        fn beat_twice(setup: &str) -> String {
            format!(
                "mkdir plain timed; (cd plain; {setup} {BEAT}) & \
                 (cd timed; exec timeout 20 sh -c '{setup} {BEAT}') &"
            )
        }

        /// Where commands run: here and, as root, in a `chroot` too, as on a
        /// server. CI runs these tests again as root, through `sudo`.
        fn roots() -> impl Iterator<Item = Option<&'static Path>> {
            let chroot = crate::git::is_root().then_some(Some(Path::new("/")));
            std::iter::once(None).chain(chroot)
        }

        fn folder() -> PathBuf {
            let dir = std::env::temp_dir().join(format!("hinoko-group-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        /// The exit code and the output of `command`, run in `dir`.
        async fn run_command(
            chroot: Option<&Path>,
            limits: Limits,
            dir: &Path,
            command: &str,
        ) -> (Option<i32>, String) {
            let (out, rx) = mpsc::channel(OUTPUT_QUEUE);
            let mut output = Output {
                deployment: Uuid::nil(),
                out: &out,
                sent: 0,
            };
            let log = tokio::spawn(read(rx, Duration::ZERO));
            let code = run_one(chroot, limits, dir.to_str().unwrap(), command, &mut output)
                .await
                .unwrap();
            drop(out);
            (code, log.await.unwrap())
        }

        /// The whole output, by a hub that takes `every` to read a message.
        async fn read(mut rx: mpsc::Receiver<AgentMessage>, every: Duration) -> String {
            let mut log = String::new();
            loop {
                tokio::time::sleep(every).await;
                match rx.recv().await {
                    Some(AgentMessage::DeployLog { text, .. }) => log.push_str(&text),
                    _ => return log,
                }
            }
        }

        fn beats(dir: &Path) -> u64 {
            std::fs::metadata(dir.join("beats")).map_or(0, |meta| meta.len())
        }

        /// Waits until `beats` grows.
        async fn wait_for_a_beat(dir: &Path) {
            let before = beats(dir);
            for _ in 0..200 {
                if beats(dir) > before {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("nothing runs");
        }

        /// Checks that `beats` no longer grows.
        async fn assert_nothing_runs(dir: &Path) {
            // A write under way when its process was killed.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let before = beats(dir);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(beats(dir), before, "something still runs");
        }

        #[tokio::test]
        async fn a_command_ends_with_its_shell_and_spares_the_background() {
            let limits = Limits {
                drain: Duration::from_millis(200),
                ..LIMITS
            };
            for chroot in roots() {
                let dir = folder();
                let command = format!("({BEAT}) & echo started");
                let (code, log) = run_command(chroot, limits, &dir, &command).await;
                assert_eq!(code, Some(0));
                assert!(log.contains("started\n"), "{log}");
                // Its output is still read: writing to it does not end it. The
                // first beat may be one already under way.
                wait_for_a_beat(&dir).await;
                wait_for_a_beat(&dir).await;
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        #[tokio::test]
        async fn a_command_past_its_limit_ends_with_all_it_started() {
            let limits = Limits {
                command: Duration::from_secs(2),
                grace: Duration::from_millis(300),
                ..LIMITS
            };
            // The shell ends when asked to, what it started does not.
            let started = beat_twice("trap \"\" TERM;");
            let command = format!("{started} trap 'echo asked; exit 0' TERM; wait");
            for chroot in roots() {
                let dir = folder();
                let (code, log) = run_command(chroot, limits, &dir, &command).await;
                assert_eq!(code, None);
                assert!(log.contains("asked\n"), "{log}");
                assert!(log.ends_with("\n[stopped after 0 min]\n"), "{log}");
                for name in ["plain", "timed"] {
                    assert!(beats(&dir.join(name)) > 0, "{name}");
                    assert_nothing_runs(&dir.join(name)).await;
                }
                let _ = std::fs::remove_dir_all(&dir);
            }
        }

        #[tokio::test]
        async fn a_dropped_command_ends_with_all_it_started() {
            let dir = folder();
            let folder = dir.clone();
            let command = tokio::spawn(async move {
                let command = format!("{} wait", beat_twice(""));
                run_command(None, LIMITS, &folder, &command).await
            });
            let folders = ["plain", "timed"].map(|name| dir.join(name));
            for folder in &folders {
                wait_for_a_beat(folder).await;
            }
            command.abort();
            assert!(command.await.unwrap_err().is_cancelled());
            for folder in &folders {
                assert_nothing_runs(folder).await;
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn a_hub_that_reads_slowly_gets_the_end_of_the_output() {
            let limits = Limits {
                drain: Duration::from_millis(300),
                ..LIMITS
            };
            let (out, rx) = mpsc::channel(1);
            let log = tokio::spawn(read(rx, Duration::from_millis(350)));
            let mut output = Output {
                deployment: Uuid::nil(),
                out: &out,
                sent: 0,
            };
            let command = "head -c 200000 /dev/zero | tr '\\0' a; echo end";
            let code = run_one(None, limits, "/", command, &mut output).await;
            assert_eq!(code.unwrap(), Some(0));
            drop(out);
            let log = log.await.unwrap();
            assert_eq!(log.len(), 200_004);
            assert!(log.ends_with("aend\n"));
        }
    }
}
