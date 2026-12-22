//! Runs a project's deployment commands on the server and streams their output.
//!
//! In a container (`HINOKO_HOST_ROOT` other than `/`) the commands run in a
//! `chroot` into the server's root, as root: `docker compose` and the rest see
//! the server's own paths and tools, not the agent's container. Setting
//! `HINOKO_DEPLOY_CHROOT=false` runs them in the agent's own system instead
//! (the development stack, whose "server" is a bare volume).

use std::{path::Path, process::Stdio, time::Duration};

use hinoko_protocol::{AgentError, AgentMessage, AgentReply, CommandFailure, MAX_DEPLOYMENT_LOG};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    sync::mpsc,
    time::Instant,
};
use uuid::Uuid;

use crate::files::{Failure, HostFs};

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

/// The hub's `Deploy` request: runs the commands, its output sent on `out`.
pub async fn answer(
    fs: &HostFs,
    deployment: Uuid,
    path: &str,
    commands: &[String],
    out: &mpsc::Sender<AgentMessage>,
) -> AgentReply {
    run(fs, LIMITS, deployment, path, commands, out)
        .await
        .map_or_else(
            |Failure { code, message }| AgentReply::Error { code, message },
            |failed| AgentReply::Deployed { failed },
        )
}

async fn run(
    fs: &HostFs,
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

/// A command's shell. It leads a process group, which what it starts belongs
/// to: all of it is killed when this is dropped before the shell has ended.
struct Shell(Child);

impl Shell {
    /// Asks the whole group to end, then kills what is left after `grace`.
    async fn stop(&mut self, grace: Duration) {
        self.signal(false);
        // The shell is not waited for meanwhile, even when it ends: the group
        // keeps its id until then.
        tokio::time::sleep(grace).await;
        self.signal(true);
        let _ = self.0.wait().await;
    }

    /// Asks the group to end, or kills it. Nothing once the shell was waited
    /// for: what it left in the background goes on.
    fn signal(&mut self, kill: bool) {
        #[cfg(unix)]
        if let Some(group) = self.0.id().and_then(|id| i32::try_from(id).ok()) {
            let signal = if kill { libc::SIGKILL } else { libc::SIGTERM };
            // SAFETY: `killpg` only sends a signal, to the shell's own group.
            unsafe { libc::killpg(group, signal) };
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
    #[cfg(unix)]
    cmd.process_group(0);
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
            run(&fs, LIMITS, Uuid::nil(), dir, &commands, &out).await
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
        let failed = run(&fs, LIMITS, Uuid::nil(), path, &commands, &out)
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

    /// The process groups of commands. The `chroot` into `/` goes through the
    /// same program as on a server, but needs no root.
    #[cfg(target_os = "linux")]
    mod groups {
        use std::path::PathBuf;

        use super::*;

        /// Writes to its output and to the file `beats` for some 20 seconds,
        /// or until its output is closed.
        const BEAT: &str =
            "for i in $(seq 400); do sleep 0.05; echo beat; echo >> beats; done 2>/dev/null";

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
            for chroot in [None, Some(Path::new("/"))] {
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
            let dir = folder();
            // The shell ends when asked to, what it started does not.
            let command = format!("(trap '' TERM; {BEAT}) & trap 'echo asked; exit 0' TERM; wait");
            let (code, log) = run_command(Some(Path::new("/")), limits, &dir, &command).await;
            assert_eq!(code, None);
            assert!(log.contains("asked\n"), "{log}");
            assert!(log.ends_with("\n[stopped after 0 min]\n"), "{log}");
            assert!(beats(&dir) > 0);
            assert_nothing_runs(&dir).await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn a_dropped_command_ends_with_all_it_started() {
            let dir = folder();
            let folder = dir.clone();
            let command = tokio::spawn(async move {
                run_command(None, LIMITS, &folder, &format!("({BEAT}) & wait")).await
            });
            wait_for_a_beat(&dir).await;
            command.abort();
            assert!(command.await.unwrap_err().is_cancelled());
            assert_nothing_runs(&dir).await;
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
