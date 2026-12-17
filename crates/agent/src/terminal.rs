//! Terminals: root shells on the server, each in a PTY, that the hub relays to
//! a browser.
//!
//! A shell runs like deployment commands (see `deploy`): in a `chroot` into the
//! server's root, as root, as a login shell with a clean environment; or, with
//! `HINOKO_DEPLOY_CHROOT=false` or without the server's root mounted, in the
//! agent's own system, without the agent's settings. It is root's shell in the
//! server's `/etc/passwd`, `/bin/sh` when that one is missing.
//!
//! Output goes to the hub in messages of at most `CHUNK` bytes, gathering what
//! is ready; once `TERMINAL_WINDOW` messages wait for the hub's ack, the agent
//! stops reading, so the shell blocks rather than memory filling up. A shell
//! ends when the hub closes its terminal or the connection drops: its terminal
//! is hung up (`SIGHUP` to the shell and its foreground job), and the shell is
//! killed if it is still there `HANGUP_GRACE` later.
//!
//! A terminal can also be a shell in a running container, as `docker exec -it`
//! opens one, through Docker's API rather than its command line (which the
//! agent's image lacks): `bash` when the image has it, else `sh`, as the
//! container's default user. Docker leaves an exec running when its client
//! goes, so its processes carry a marker in their environment
//! (`HINOKO_TERMINAL`), and closing the terminal hangs them up, then kills
//! what is left of them `HANGUP_GRACE` later, from another exec.
//!
//! In an AI workspace's container (see `workspaces`), a terminal can attach to
//! one of its tmux sessions instead, `agent` running the AI agent or `shell`,
//! started when missing: closing the terminal ends the tmux client, not the
//! session. tmux's server is started without the marker, so it stays.
//!
//! `HINOKO_AGENT_TERMINAL=false` refuses every terminal, on the server and in
//! containers: the agent answers each opening with an error and starts nothing.
//! The hub learns it from the agent's hello. Deployment commands and cloning
//! still run commands on the server.

// Elsewhere than on Unix no shell starts: most of this module goes unused.
#![cfg_attr(not(unix), allow(dead_code))]

use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

use hinoko_protocol::{AgentMessage, TERMINAL_WINDOW, WorkspaceSession};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::{
    docker::{Attached, Docker},
    files::{Failure, HostFs},
};

/// The variable that turns terminals off.
const ENABLED_VAR: &str = "HINOKO_AGENT_TERMINAL";
/// Terminals open at once on this server, whatever the hub asks.
const MAX_TERMINALS: usize = 32;
/// Largest output message, in bytes.
const CHUNK: usize = 32 * 1024;
/// Keystroke messages waiting for the shell to read them; more are dropped.
const INPUT_QUEUE: usize = 256;
/// How long a hung-up shell may take to exit before it is killed.
const HANGUP_GRACE: Duration = Duration::from_secs(2);
/// How long the last output of a shell that exited may take to be read.
const DRAIN_GRACE: Duration = Duration::from_millis(250);
/// Changes to root's home, then becomes root's login shell; `$1` is the shell,
/// `$2` the home folder.
const LOGIN: &str = r#"cd -- "$2" 2>/dev/null || cd /; exec "$1" -l"#;
/// The shell of a container: bash when the image has it, else sh.
const CONTAINER_SHELL: &str = "if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh";
/// The variable that marks the processes of a container's terminal, its value
/// being the terminal's id.
const MARKER: &str = "HINOKO_TERMINAL";
/// Hangs up the processes of a container's terminal (`$1`: its id), then
/// kills those still there two seconds (`HANGUP_GRACE`) later.
const HANG_UP: &str = r#"pids() { for p in /proc/[0-9]*; do grep -qsF "HINOKO_TERMINAL=$1" "$p/environ" && echo "${p#/proc/}"; done; }
kill -HUP $(pids "$1") 2>/dev/null; sleep 2; kill -KILL $(pids "$1") 2>/dev/null; exit 0"#;
/// Attaches to the tmux session `$1` of an AI workspace, made running `$2`
/// when missing. Its server starts without the marker, so hanging up the
/// terminal ends the client alone.
const ATTACH: &str = r#"env -u HINOKO_TERMINAL tmux start-server \; set-option -g exit-empty off
exec tmux new-session -A -s "$1" -c /workspace "$2""#;
/// What each session of a workspace runs, then a shell once it ends.
const AGENT_SESSION: &str = r#"eval "$HINOKO_AGENT_COMMAND"; exec bash -l"#;
const SHELL_SESSION: &str = "exec bash -l";
/// How long the exit code of a container's shell may take to be known once
/// its output ended.
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// The first wait before a resize comes again (see `Inputs`).
const RESIZE_AGAIN: Duration = Duration::from_millis(10);
/// The last wait, doubled from `RESIZE_AGAIN`: a resize comes again for about
/// five seconds.
const RESIZE_AGAIN_MAX: Duration = Duration::from_millis(2560);

/// What goes to a shell's terminal, in order.
enum Input {
    Keys(Vec<u8>),
    Resize { cols: u16, rows: u16 },
}

/// A terminal's input, in which the last resize comes again after
/// `RESIZE_AGAIN`, then after twice as long each time. Readline reads the
/// terminal's size and writes it back whenever it gets ready to read a line,
/// so a resize that lands between the two is undone. A terminal ignores a
/// size it already has.
struct Inputs {
    rx: mpsc::Receiver<Input>,
    /// The last size, when it comes again, and the wait before that.
    again: Option<((u16, u16), tokio::time::Instant, Duration)>,
}

impl Inputs {
    fn new(rx: mpsc::Receiver<Input>) -> Self {
        Self { rx, again: None }
    }

    async fn next(&mut self) -> Option<Input> {
        let item = match self.again {
            None => self.rx.recv().await,
            Some(((cols, rows), at, wait)) => {
                match tokio::time::timeout_at(at, self.rx.recv()).await {
                    Ok(item) => item,
                    Err(_) => {
                        let wait = wait * 2;
                        self.again =
                            (wait <= RESIZE_AGAIN_MAX).then_some(((cols, rows), at + wait, wait));
                        return Some(Input::Resize { cols, rows });
                    }
                }
            }
        };
        if let Some(Input::Resize { cols, rows }) = &item {
            let at = tokio::time::Instant::now() + RESIZE_AGAIN;
            self.again = Some(((*cols, *rows), at, RESIZE_AGAIN));
        }
        item
    }
}

struct Session {
    input: mpsc::Sender<Input>,
    /// Output messages the hub may still receive before its next ack.
    window: Arc<Semaphore>,
    /// Dropping it ends the session.
    _close: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// Whether this agent opens terminals: on unless `HINOKO_AGENT_TERMINAL` is
/// `false`.
pub fn enabled() -> bool {
    parse_enabled(std::env::var(ENABLED_VAR).ok().as_deref())
}

fn parse_enabled(value: Option<&str>) -> bool {
    !value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
}

/// The terminals of one connection to the hub; dropping it closes them all.
pub struct Terminals {
    fs: HostFs,
    docker: Docker,
    out: mpsc::UnboundedSender<AgentMessage>,
    /// `HINOKO_AGENT_TERMINAL`: false refuses every terminal.
    enabled: bool,
    sessions: HashMap<Uuid, Session>,
}

impl Terminals {
    pub fn new(
        fs: HostFs,
        docker: Docker,
        out: mpsc::UnboundedSender<AgentMessage>,
        enabled: bool,
    ) -> Self {
        Self {
            fs,
            docker,
            out,
            enabled,
            sessions: HashMap::new(),
        }
    }

    /// Starts a shell for the terminal `id`, on the server or in `container`,
    /// or attaches to the workspace session `attach` there; tells the hub
    /// `TerminalOpened`, or `TerminalExit` with the reason it could not.
    pub fn open(
        &mut self,
        id: Uuid,
        cols: u16,
        rows: u16,
        container: Option<String>,
        attach: Option<WorkspaceSession>,
    ) {
        if !self.enabled {
            tracing::warn!(%id, "terminal refused: HINOKO_AGENT_TERMINAL is false");
            let _ = self.out.send(AgentMessage::TerminalExit {
                session: id,
                exit_code: None,
                error: Some("terminals are disabled on this server".into()),
            });
            return;
        }
        // Shells that ended, whose terminal the hub has not closed yet.
        self.sessions.retain(|_, s| !s.task.is_finished());
        if self.sessions.contains_key(&id) {
            tracing::warn!(%id, "terminal already open");
            return;
        }
        let started = if self.sessions.len() >= MAX_TERMINALS {
            Err(format!(
                "this server already runs {MAX_TERMINALS} terminals"
            ))
        } else if attach.is_some()
            && !container
                .as_deref()
                .is_some_and(|c| c.starts_with(WORKSPACE_PREFIX))
        {
            Err("only an AI workspace's container has its sessions".into())
        } else if let Some(container) = container {
            Ok(start_in_container(
                &self.docker,
                id,
                (cols, rows),
                container,
                attach,
                &self.out,
            ))
        } else {
            start(&self.fs, id, cols, rows, &self.out)
        };
        match started {
            Ok(session) => {
                self.sessions.insert(id, session);
            }
            Err(error) => {
                tracing::warn!(%id, %error, "cannot open a terminal");
                let _ = self.out.send(AgentMessage::TerminalExit {
                    session: id,
                    exit_code: None,
                    error: Some(error),
                });
            }
        }
    }

    pub fn input(&self, id: Uuid, keys: Vec<u8>) {
        self.send(id, Input::Keys(keys));
    }

    pub fn resize(&self, id: Uuid, cols: u16, rows: u16) {
        self.send(id, Input::Resize { cols, rows });
    }

    /// The hub passed one more output message on: one more may be sent.
    pub fn ack(&self, id: Uuid) {
        if let Some(session) = self.sessions.get(&id)
            && session.window.available_permits() < TERMINAL_WINDOW
        {
            session.window.add_permits(1);
        }
    }

    /// Ends the terminal: its shell is hung up, then killed.
    pub fn close(&mut self, id: Uuid) {
        self.sessions.remove(&id);
    }

    fn send(&self, id: Uuid, input: Input) {
        if let Some(session) = self.sessions.get(&id)
            && session.input.try_send(input).is_err()
        {
            tracing::warn!(%id, "terminal input dropped: the shell does not read it");
        }
    }
}

/// Root's shell and home folder on the server whose root is at `root`.
fn login_shell(root: &Path) -> (String, String) {
    let passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
    let (shell, home) = root_entry(&passwd);
    let shell = shell
        .filter(|shell| usable_shell(root, shell))
        .unwrap_or("/bin/sh");
    (shell.to_owned(), home.unwrap_or("/root").to_owned())
}

/// Root's shell and home folder in the text of a `passwd` file.
fn root_entry(passwd: &str) -> (Option<&str>, Option<&str>) {
    fn some(field: &str) -> Option<&str> {
        Some(field.trim()).filter(|f| f.starts_with('/'))
    }
    passwd
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.len() >= 7 && fields[0] == "root")
        .map_or((None, None), |fields| (some(fields[6]), some(fields[5])))
}

/// Whether `shell` exists under `root` and lets one log in.
fn usable_shell(root: &Path, shell: &str) -> bool {
    !shell.ends_with("/nologin")
        && !shell.ends_with("/false")
        // A link may point outside the agent's view of the server: it counts.
        && root
            .join(shell.trim_start_matches('/'))
            .symlink_metadata()
            .is_ok()
}

#[cfg(not(unix))]
fn start(
    _fs: &HostFs,
    _id: Uuid,
    _cols: u16,
    _rows: u16,
    _out: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<Session, String> {
    Err("terminals need a Unix server".to_owned())
}

#[cfg(unix)]
fn start(
    fs: &HostFs,
    id: Uuid,
    cols: u16,
    rows: u16,
    out: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<Session, String> {
    let root = fs.root();
    let (shell, home) = login_shell(root);
    let (pty, pts) = pty_process::open().map_err(|e| format!("cannot open a terminal: {e}"))?;
    pty.resize(size(cols, rows))
        .map_err(|e| format!("cannot size the terminal: {e}"))?;

    let command = if crate::deploy::use_chroot(root) {
        // On the server, a login shell builds root's usual environment from a
        // clean one, as for deployment commands.
        pty_process::Command::new("chroot")
            .arg(root)
            .args(["/bin/sh", "-c", LOGIN, "sh"])
            .args([&shell, &home])
            .env_clear()
            .env("PATH", crate::deploy::PATH)
            .env("HOME", &home)
            .env("SHELL", &shell)
            .env("USER", "root")
            .env("LOGNAME", "root")
            .env("LANG", "C.UTF-8")
    } else {
        // In the agent's container: its own environment (toolchains set by the
        // image), less its secrets, in an interactive shell that keeps it.
        let mut command = pty_process::Command::new(&shell);
        for (name, _) in std::env::vars_os() {
            if crate::deploy::is_secret(&name.to_string_lossy()) {
                command = command.env_remove(name);
            }
        }
        if std::env::var_os("LANG").is_none() {
            command = command.env("LANG", "C.UTF-8");
        }
        let dir = std::env::var("HOME")
            .ok()
            .filter(|home| std::fs::read_dir(home).is_ok())
            .unwrap_or_else(|| "/".to_owned());
        command.current_dir(dir)
    };
    let child = command
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .kill_on_drop(true)
        .spawn(pts)
        .map_err(|e| format!("cannot start {shell}: {e}"))?;
    tracing::info!(%id, %shell, "terminal opened");
    // Before any output, which the session's tasks send.
    let _ = out.send(AgentMessage::TerminalOpened { session: id });

    let (input, input_rx) = mpsc::channel(INPUT_QUEUE);
    let window = Arc::new(Semaphore::new(TERMINAL_WINDOW));
    let (close, closed) = oneshot::channel();
    let task = tokio::spawn(run(
        id,
        child,
        pty,
        input_rx,
        window.clone(),
        closed,
        out.clone(),
    ));
    Ok(Session {
        input,
        window,
        _close: close,
        task,
    })
}

#[cfg(unix)]
fn size(cols: u16, rows: u16) -> pty_process::Size {
    pty_process::Size::new(rows.max(1), cols.max(1))
}

/// One shell, until it exits or its terminal is closed.
#[cfg(unix)]
async fn run(
    id: Uuid,
    mut child: tokio::process::Child,
    pty: pty_process::Pty,
    input: mpsc::Receiver<Input>,
    window: Arc<Semaphore>,
    closed: oneshot::Receiver<()>,
    out: mpsc::UnboundedSender<AgentMessage>,
) {
    let (reader, writer) = pty.into_split();
    let mut reader = tokio::spawn(read_output(id, reader, window, out.clone()));
    let writer = tokio::spawn(write_input(writer, input));
    tokio::select! {
        status = child.wait() => {
            // What the shell printed last may still be in the terminal.
            if tokio::time::timeout(DRAIN_GRACE, &mut reader).await.is_err() {
                stop(reader).await;
            }
            stop(writer).await;
            let exit_code = status.ok().and_then(|s| s.code());
            tracing::info!(%id, ?exit_code, "terminal shell exited");
            let _ = out.send(AgentMessage::TerminalExit {
                session: id,
                exit_code,
                error: None,
            });
        }
        _ = closed => {
            // Closing the master side of the terminal hangs it up.
            stop(reader).await;
            stop(writer).await;
            if tokio::time::timeout(HANGUP_GRACE, child.wait()).await.is_err() {
                let _ = child.kill().await;
            }
            tracing::info!(%id, "terminal closed");
        }
    }
}

async fn stop(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

/// Sends a shell's output to the hub, as its window lets, until it ends.
async fn read_output(
    id: Uuid,
    mut output: impl AsyncRead + Unpin,
    window: Arc<Semaphore>,
    out: mpsc::UnboundedSender<AgentMessage>,
) {
    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;

    let mut buf = vec![0; CHUNK];
    loop {
        // A place in the window first: until the hub acknowledges some output,
        // the terminal fills up and the shell's writes block.
        let Ok(permit) = window.acquire().await else {
            return;
        };
        // The end of a terminal's output reads as an error (EIO) on Linux.
        let mut len = match output.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        // Whatever else is ready goes in the same message, without waiting.
        while len < buf.len() {
            match output.read(&mut buf[len..]).now_or_never() {
                Some(Ok(n)) if n > 0 => len += n,
                _ => break,
            }
        }
        permit.forget();
        let data = buf[..len].to_vec();
        if out
            .send(AgentMessage::TerminalOutput { session: id, data })
            .is_err()
        {
            return;
        }
    }
}

#[cfg(unix)]
async fn write_input(mut pty: pty_process::OwnedWritePty, input: mpsc::Receiver<Input>) {
    use tokio::io::AsyncWriteExt;

    let mut input = Inputs::new(input);
    while let Some(item) = input.next().await {
        match item {
            Input::Keys(keys) => {
                if pty.write_all(&keys).await.is_err() {
                    return;
                }
            }
            Input::Resize { cols, rows } => {
                let _ = pty.resize(size(cols, rows));
            }
        }
    }
}

/// Starts a shell in a running container for the terminal `id`, of `cols` ×
/// `rows`; it opens once Docker attached to it.
fn start_in_container(
    docker: &Docker,
    id: Uuid,
    size: (u16, u16),
    container: String,
    attach: Option<WorkspaceSession>,
    out: &mpsc::UnboundedSender<AgentMessage>,
) -> Session {
    let (input, input_rx) = mpsc::channel(INPUT_QUEUE);
    let window = Arc::new(Semaphore::new(TERMINAL_WINDOW));
    let (close, closed) = oneshot::channel();
    let shell = ContainerShell {
        docker: docker.clone(),
        id,
        container,
        attach,
    };
    let task = tokio::spawn(shell.run(size, input_rx, window.clone(), closed, out.clone()));
    Session {
        input,
        window,
        _close: close,
        task,
    }
}

/// A terminal's shell in a container.
struct ContainerShell {
    docker: Docker,
    id: Uuid,
    container: String,
    /// The workspace session it attaches to, instead of a shell.
    attach: Option<WorkspaceSession>,
}

impl ContainerShell {
    /// Runs the shell until it exits or its terminal is closed.
    async fn run(
        self,
        (cols, rows): (u16, u16),
        input: mpsc::Receiver<Input>,
        window: Arc<Semaphore>,
        mut closed: oneshot::Receiver<()>,
        out: mpsc::UnboundedSender<AgentMessage>,
    ) {
        let id = self.id;
        let (exec, terminal) = match self.attach(cols, rows).await {
            Ok(attached) => attached,
            Err(Failure { message, .. }) => {
                tracing::warn!(%id, container = %self.container, %message, "cannot open a shell in a container");
                let _ = out.send(AgentMessage::TerminalExit {
                    session: id,
                    exit_code: None,
                    error: Some(message),
                });
                return;
            }
        };
        // Closed while Docker started it: it goes at once.
        if !matches!(closed.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return self.hang_up().await;
        }
        tracing::info!(%id, container = %self.container, "terminal opened in a container");
        // Before any output, which the session's tasks send.
        let _ = out.send(AgentMessage::TerminalOpened { session: id });
        let (reader, writer) = tokio::io::split(terminal);
        let mut reader = tokio::spawn(read_output(id, reader, window, out.clone()));
        let writer = tokio::spawn(write_to_exec(
            self.docker.clone(),
            exec.clone(),
            writer,
            input,
        ));
        tokio::select! {
            _ = &mut reader => {
                // Docker ends the output when the shell exits. The output also
                // stops when the hub is gone, the shell still running: then it
                // is hung up.
                stop(writer).await;
                let exit_code = match self.ended(&exec).await {
                    Some(exit_code) => {
                        tracing::info!(%id, ?exit_code, "container shell exited");
                        exit_code
                    }
                    None => {
                        self.hang_up().await;
                        tracing::info!(%id, "container shell hung up: its output ended while it ran");
                        None
                    }
                };
                let _ = out.send(AgentMessage::TerminalExit {
                    session: id,
                    exit_code,
                    error: None,
                });
            }
            _ = closed => {
                stop(reader).await;
                stop(writer).await;
                self.hang_up().await;
                tracing::info!(%id, "terminal closed");
            }
        }
    }

    /// Creates the shell's exec and attaches to its terminal.
    async fn attach(&self, cols: u16, rows: u16) -> Result<(String, Attached), Failure> {
        let config = serde_json::json!({
            "AttachStdin": true,
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": true,
            "ConsoleSize": [rows, cols],
            "Env": [
                "TERM=xterm-256color",
                "COLORTERM=truecolor",
                format!("{MARKER}={}", self.id),
            ],
            "Cmd": command(self.attach),
        });
        let exec = self.docker.create_exec(&self.container, &config).await?;
        let terminal = self.docker.attach_exec(&exec, cols, rows).await?;
        // Docker before API 1.42 ignores `ConsoleSize`.
        let _ = self.docker.resize_exec(&exec, cols, rows).await;
        Ok((exec, terminal))
    }

    /// Whether the shell ended, with its exit code when Docker knows it; none
    /// when it still runs `EXIT_GRACE` later, or Docker cannot tell.
    async fn ended(&self, exec: &str) -> Option<Option<i32>> {
        let deadline = tokio::time::Instant::now() + EXIT_GRACE;
        loop {
            match self.docker.exec_ended(exec).await {
                Ok(Some(code)) => return Some(code),
                Ok(None) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                _ => return None,
            }
        }
    }

    /// Hangs up the terminal's processes, then kills what is left of them.
    async fn hang_up(&self) {
        let config = serde_json::json!({
            "AttachStdin": false,
            "AttachStdout": false,
            "AttachStderr": false,
            "Tty": false,
            "Cmd": ["/bin/sh", "-c", HANG_UP, "sh", self.id.to_string()],
        });
        let hung_up = async {
            let exec = self.docker.create_exec(&self.container, &config).await?;
            self.docker.start_exec(&exec).await
        };
        if let Err(failure) = hung_up.await {
            tracing::warn!(id = %self.id, container = %self.container, message = %failure.message, "cannot end a container terminal's processes");
        }
    }
}

/// The names of AI workspaces' containers start with it.
const WORKSPACE_PREFIX: &str = "hinoko-workspace-";

/// What a container's terminal runs: a shell, or tmux attached to a
/// workspace's session.
fn command(attach: Option<WorkspaceSession>) -> serde_json::Value {
    let (name, run) = match attach {
        None => return serde_json::json!(["/bin/sh", "-c", CONTAINER_SHELL]),
        Some(WorkspaceSession::Agent) => ("agent", AGENT_SESSION),
        Some(WorkspaceSession::Shell) => ("shell", SHELL_SESSION),
    };
    serde_json::json!(["/bin/sh", "-c", ATTACH, "sh", name, run])
}

/// Writes keystrokes to a container shell's terminal, and resizes it.
async fn write_to_exec(
    docker: Docker,
    exec: String,
    mut terminal: impl AsyncWrite + Unpin,
    input: mpsc::Receiver<Input>,
) {
    use tokio::io::AsyncWriteExt;

    let mut input = Inputs::new(input);
    while let Some(item) = input.next().await {
        match item {
            Input::Keys(keys) => {
                if terminal.write_all(&keys).await.is_err() || terminal.flush().await.is_err() {
                    return;
                }
            }
            Input::Resize { cols, rows } => {
                let _ = docker.resize_exec(&exec, cols, rows).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminals_are_on_unless_turned_off() {
        assert!(parse_enabled(None));
        assert!(parse_enabled(Some("")));
        assert!(parse_enabled(Some("true")));
        assert!(!parse_enabled(Some("false")));
        assert!(!parse_enabled(Some(" False ")));
        assert!(!parse_enabled(Some("0")));
    }

    /// Each attach starts tmux's server without the marker before the
    /// client, which carries it: a server killed in the container comes back
    /// without it, and its sessions outlive the next terminal.
    #[cfg(unix)]
    #[test]
    fn attaches_to_a_server_started_without_the_marker() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("hinoko-attach-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls");
        let tmux = dir.join("tmux");
        std::fs::write(
            &tmux,
            format!(
                "#!/bin/sh\necho \"marker=${{HINOKO_TERMINAL-}} $*\" >> {}\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&tmux, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cmd = command(Some(WorkspaceSession::Agent));
        let args: Vec<&str> = cmd
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        for _ in 0..2 {
            let status = std::process::Command::new(args[0])
                .args(&args[1..])
                .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
                .env(MARKER, "t1")
                .status()
                .unwrap();
            assert!(status.success());
        }
        let calls = std::fs::read_to_string(&log).unwrap();
        let calls: Vec<&str> = calls.lines().collect();
        let start = "marker= start-server ; set-option -g exit-empty off";
        let attach = format!("marker=t1 new-session -A -s agent -c /workspace {AGENT_SESSION}");
        assert_eq!(calls, [start, &attach, start, &attach]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_disabled_agent_refuses_every_terminal() {
        let (out, mut rx) = mpsc::unbounded_channel();
        let fs = HostFs::new("/".into());
        let mut terminals = Terminals::new(fs.clone(), Docker::new(fs), out, false);
        for container in [None, Some("web".to_owned())] {
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24, container, None);
            assert!(matches!(
                rx.try_recv(),
                Ok(AgentMessage::TerminalExit { session, error: Some(_), .. }) if session == id
            ));
        }
        assert!(terminals.sessions.is_empty());
    }

    #[test]
    fn reads_root_s_shell_and_home() {
        let passwd = "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      root:x:0:0:root:/root:/bin/bash\n";
        assert_eq!(root_entry(passwd), (Some("/bin/bash"), Some("/root")));
        assert_eq!(root_entry("root:x:0:0::/:\n"), (None, Some("/")));
        assert_eq!(root_entry("rooter:x:0:0::/r:/bin/zsh\n"), (None, None));
        assert_eq!(root_entry(""), (None, None));
    }

    #[test]
    fn refuses_shells_that_cannot_log_in() {
        let root = std::env::temp_dir().join(format!("hinoko-shells-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin/zsh"), "").unwrap();
        std::fs::write(root.join("bin/false"), "").unwrap();
        assert!(usable_shell(&root, "/bin/zsh"));
        assert!(!usable_shell(&root, "/bin/fish"), "missing");
        assert!(!usable_shell(&root, "/bin/false"));
        assert!(!usable_shell(&root, "/usr/sbin/nologin"));

        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/var/root:/bin/fish\n",
        )
        .unwrap();
        assert_eq!(
            login_shell(&root),
            ("/bin/sh".to_owned(), "/var/root".to_owned())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    mod shell {
        use std::time::Duration;

        use super::*;

        /// The output of a terminal until `until` shows up in it, acknowledging
        /// each message; `None` when the shell exits first (with its code).
        async fn read_until(
            terminals: &Terminals,
            rx: &mut mpsc::UnboundedReceiver<AgentMessage>,
            id: Uuid,
            until: &str,
        ) -> Result<String, Option<i32>> {
            let mut text = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !text.contains(until) {
                let message = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("no {until:?} in {text:?}"))
                    .expect("channel open");
                match message {
                    AgentMessage::TerminalOutput { session, data } if session == id => {
                        text.push_str(&String::from_utf8_lossy(&data));
                        terminals.ack(id);
                    }
                    AgentMessage::TerminalExit {
                        session, exit_code, ..
                    } if session == id => return Err(exit_code),
                    _ => {}
                }
            }
            Ok(text)
        }

        fn terminals() -> (Terminals, mpsc::UnboundedReceiver<AgentMessage>) {
            let (out, rx) = mpsc::unbounded_channel();
            let fs = HostFs::new("/".into());
            (Terminals::new(fs.clone(), Docker::new(fs), out, true), rx)
        }

        #[tokio::test]
        async fn runs_a_shell_in_a_terminal() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 100, 30, None, None);
            assert!(matches!(
                rx.recv().await,
                Some(AgentMessage::TerminalOpened { session }) if session == id
            ));
            terminals.input(id, b"stty size; echo \"term=$TERM\"\n".to_vec());
            let text = read_until(&terminals, &mut rx, id, "term=xterm-256color")
                .await
                .unwrap();
            assert!(text.contains("30 100"), "{text}");

            // Before its prompt, readline reads the size and writes it back: a
            // resize in between is undone until it comes again, which a
            // `stty size` sent right after it may not wait for. So wait for
            // the prompt, which the quotes keep the echoed line from matching.
            terminals.input(id, b"PS1='r''dy> '\n".to_vec());
            read_until(&terminals, &mut rx, id, "rdy> ").await.unwrap();

            terminals.resize(id, 120, 40);
            terminals.input(id, b"stty size\n".to_vec());
            read_until(&terminals, &mut rx, id, "40 120").await.unwrap();

            terminals.input(id, b"exit 3\n".to_vec());
            let exit = read_until(&terminals, &mut rx, id, "never printed").await;
            assert_eq!(exit, Err(Some(3)));
        }

        #[tokio::test]
        async fn a_resize_undone_by_the_shell_comes_again() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 100, 30, None, None);
            assert!(matches!(
                rx.recv().await,
                Some(AgentMessage::TerminalOpened { session }) if session == id
            ));
            // Like readline, puts the old size back once after the resize,
            // then prints "restored" once the new size is back. The octal
            // escapes keep the echoed line from matching.
            terminals.input(
                id,
                br#"sh -c 'back() { trap check WINCH; stty rows 30 cols 100; }; check() { [ "$(stty size)" = "40 120" ] && printf "res\164ored\n"; }; trap back WINCH; printf "arm\145d\n"; while :; do sleep 0.05; done'
"#
                .to_vec(),
            );
            read_until(&terminals, &mut rx, id, "armed").await.unwrap();

            terminals.resize(id, 120, 40);
            read_until(&terminals, &mut rx, id, "restored")
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn closing_a_terminal_ends_its_shell() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24, None, None);
            // A foreground program, as a user would run. The quotes keep the
            // echoed command line from matching.
            terminals.input(id, b"echo \"p\"\"id=$$ re\"\"ady\"; sleep 600\n".to_vec());
            let text = read_until(&terminals, &mut rx, id, "ready").await.unwrap();
            let pid: u32 = text
                .split("pid=")
                .nth(1)
                .and_then(|rest| rest.split(' ').next())
                .and_then(|p| p.parse().ok())
                .unwrap_or_else(|| panic!("no pid in {text:?}"));
            let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
            assert!(proc.exists());

            terminals.close(id);
            let deadline = std::time::Instant::now() + HANGUP_GRACE + Duration::from_secs(3);
            // Gone, or a zombie until reaped: either way no longer running.
            while proc.exists()
                && !std::fs::read_to_string(proc.join("stat")).is_ok_and(|s| s.contains(") Z"))
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "shell {pid} still running"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        /// Docker as far as a container's terminal needs it: a shell in
        /// `web` that echoes each line it gets and exits with 3 on `exit`; a
        /// shell in `chatty` that prints until it is hung up; `stopped` is not
        /// running. What it was asked is kept.
        mod fake {
            use std::{convert::Infallible, path::PathBuf, sync::Mutex};

            use bytes::Bytes;
            use http_body_util::{BodyExt, Full};
            use hyper::{
                Request, Response, StatusCode, body::Incoming, server::conn::http1,
                service::service_fn,
            };
            use hyper_util::rt::TokioIo;
            use tokio::{
                io::{AsyncReadExt, AsyncWriteExt},
                net::UnixListener,
            };

            use super::*;

            #[derive(Default)]
            pub struct Asked(Mutex<Vec<(String, String)>>);

            impl Asked {
                /// The requests so far: method and path, then the body.
                pub fn all(&self) -> Vec<(String, String)> {
                    self.0.lock().unwrap().clone()
                }
            }

            pub fn docker() -> (Docker, Arc<Asked>) {
                let dir =
                    std::env::temp_dir().join(format!("hinoko-fake-docker-{}", Uuid::new_v4()));
                std::fs::create_dir_all(&dir).unwrap();
                let socket: PathBuf = dir.join("docker.sock");
                let listener = UnixListener::bind(&socket).unwrap();
                let asked = Arc::new(Asked::default());
                let kept = asked.clone();
                tokio::spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        let asked = kept.clone();
                        let service = service_fn(move |request| answer(asked.clone(), request));
                        tokio::spawn(
                            http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .with_upgrades(),
                        );
                    }
                });
                (Docker::at(socket), asked)
            }

            async fn answer(
                asked: Arc<Asked>,
                mut request: Request<Incoming>,
            ) -> Result<Response<Full<Bytes>>, Infallible> {
                let call = format!("{} {}", request.method(), request.uri());
                let upgrade = hyper::upgrade::on(&mut request);
                let body = request.into_body().collect().await.unwrap().to_bytes();
                // Execs are numbered by container, from 1.
                let execs = {
                    let mut all = asked.0.lock().unwrap();
                    all.push((call.clone(), String::from_utf8_lossy(&body).into_owned()));
                    all.iter().filter(|(c, _)| *c == call).count()
                };
                let json = |status: u16, body: String| {
                    Ok(Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(body)))
                        .unwrap())
                };
                match call.as_str() {
                    "POST /containers/web/exec" => json(201, format!(r#"{{"Id":"exec{execs}"}}"#)),
                    "POST /containers/stopped/exec" => {
                        json(409, r#"{"message":"container 4f1c is not running"}"#.into())
                    }
                    "POST /exec/exec1/start" => {
                        tokio::spawn(async move {
                            let mut terminal = TokioIo::new(upgrade.await.unwrap());
                            terminal.write_all(b"$ ").await.unwrap();
                            let (mut buf, mut line) = ([0; 1024], Vec::new());
                            while let Ok(n @ 1..) = terminal.read(&mut buf).await {
                                line.extend_from_slice(&buf[..n]);
                                while let Some(end) = line.iter().position(|b| *b == b'\n') {
                                    let said: Vec<u8> = line.drain(..=end).collect();
                                    if said == b"exit\n" {
                                        return;
                                    }
                                    terminal.write_all(b"echo: ").await.unwrap();
                                    terminal.write_all(&said).await.unwrap();
                                }
                            }
                        });
                        Ok(Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("connection", "Upgrade")
                            .header("upgrade", "tcp")
                            .body(Full::default())
                            .unwrap())
                    }
                    "GET /exec/exec1/json" => json(200, r#"{"Running":false,"ExitCode":3}"#.into()),
                    "POST /exec/exec2/start" => json(200, String::new()),
                    "POST /containers/chatty/exec" => {
                        json(201, format!(r#"{{"Id":"chatty{execs}"}}"#))
                    }
                    "POST /exec/chatty1/start" => {
                        tokio::spawn(async move {
                            let mut terminal = TokioIo::new(upgrade.await.unwrap());
                            while terminal.write_all(b"tick\n").await.is_ok() {
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                        });
                        Ok(Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("connection", "Upgrade")
                            .header("upgrade", "tcp")
                            .body(Full::default())
                            .unwrap())
                    }
                    "GET /exec/chatty1/json" => {
                        json(200, r#"{"Running":true,"ExitCode":null}"#.into())
                    }
                    "POST /exec/chatty2/start" => json(200, String::new()),
                    call if call.starts_with("POST /exec/exec1/resize") => json(201, String::new()),
                    _ => json(404, r#"{"message":"page not found"}"#.into()),
                }
            }
        }

        fn in_containers() -> (
            Terminals,
            mpsc::UnboundedReceiver<AgentMessage>,
            Arc<fake::Asked>,
        ) {
            let (out, rx) = mpsc::unbounded_channel();
            let (docker, asked) = fake::docker();
            (
                Terminals::new(HostFs::new("/".into()), docker, out, true),
                rx,
                asked,
            )
        }

        #[tokio::test]
        async fn runs_a_shell_in_a_container() {
            let (mut terminals, mut rx, asked) = in_containers();
            let id = Uuid::new_v4();
            terminals.open(id, 100, 30, Some("web".into()), None);
            assert!(matches!(
                rx.recv().await,
                Some(AgentMessage::TerminalOpened { session }) if session == id
            ));
            read_until(&terminals, &mut rx, id, "$ ").await.unwrap();
            terminals.input(id, b"hi\n".to_vec());
            read_until(&terminals, &mut rx, id, "echo: hi")
                .await
                .unwrap();
            terminals.resize(id, 120, 40);
            terminals.input(id, b"exit\n".to_vec());
            let exit = read_until(&terminals, &mut rx, id, "never printed").await;
            assert_eq!(exit, Err(Some(3)));

            let asked = asked.all();
            let (_, created) = &asked[0];
            let created: serde_json::Value = serde_json::from_str(created).unwrap();
            assert_eq!(created["Tty"], true);
            assert_eq!(created["ConsoleSize"], serde_json::json!([30, 100]));
            assert_eq!(
                created["Cmd"],
                serde_json::json!(["/bin/sh", "-c", CONTAINER_SHELL])
            );
            assert!(
                created["Env"]
                    .as_array()
                    .unwrap()
                    .contains(&format!("HINOKO_TERMINAL={id}").into())
            );
            let calls: Vec<_> = asked.iter().map(|(call, _)| call.as_str()).collect();
            assert!(
                calls.contains(&"POST /exec/exec1/resize?h=40&w=120"),
                "{calls:?}"
            );
            // It exited by itself: nothing to hang up.
            assert!(!calls.contains(&"POST /exec/exec2/start"));
        }

        #[tokio::test]
        async fn closing_a_container_terminal_ends_its_processes() {
            let (mut terminals, mut rx, asked) = in_containers();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24, Some("web".into()), None);
            read_until(&terminals, &mut rx, id, "$ ").await.unwrap();
            terminals.close(id);
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let hang_up = loop {
                let asked = asked.all();
                if asked
                    .iter()
                    .any(|(call, _)| call == "POST /exec/exec2/start")
                {
                    break asked;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "not hung up: {asked:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let (_, created) = hang_up
                .iter()
                .filter(|(call, _)| call == "POST /containers/web/exec")
                .nth(1)
                .unwrap();
            let created: serde_json::Value = serde_json::from_str(created).unwrap();
            assert_eq!(
                created["Cmd"],
                serde_json::json!(["/bin/sh", "-c", HANG_UP, "sh", id.to_string()])
            );
            assert!(rx.try_recv().is_err(), "closed: nothing more told");
        }

        #[tokio::test]
        async fn a_container_shell_whose_hub_is_gone_is_hung_up() {
            let (mut terminals, mut rx, asked) = in_containers();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24, Some("chatty".into()), None);
            read_until(&terminals, &mut rx, id, "tick").await.unwrap();
            // The hub is gone while the shell prints: its output can no
            // longer be sent, and the shell still runs.
            drop(rx);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !asked
                .all()
                .iter()
                .any(|(call, _)| call == "POST /exec/chatty2/start")
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "not hung up: {:?}",
                    asked.all()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let asked = asked.all();
            let (_, created) = asked
                .iter()
                .filter(|(call, _)| call == "POST /containers/chatty/exec")
                .nth(1)
                .unwrap();
            let created: serde_json::Value = serde_json::from_str(created).unwrap();
            assert_eq!(
                created["Cmd"],
                serde_json::json!(["/bin/sh", "-c", HANG_UP, "sh", id.to_string()])
            );
            // The terminal is still open: only its shell's output ended.
            drop(terminals);
        }

        #[tokio::test]
        async fn says_why_a_container_shell_cannot_open() {
            let (mut terminals, mut rx, _) = in_containers();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24, Some("stopped".into()), None);
            match rx.recv().await {
                Some(AgentMessage::TerminalExit {
                    session,
                    exit_code: None,
                    error: Some(error),
                }) if session == id => assert!(error.contains("is not running"), "{error}"),
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn output_waits_for_acks() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24, None, None);
            assert!(matches!(
                rx.recv().await,
                Some(AgentMessage::TerminalOpened { .. })
            ));
            terminals.input(id, b"yes hinoko\n".to_vec());
            // Without acks, the window's worth of messages arrives, then nothing.
            let mut received = 0;
            while let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
            {
                if matches!(message, AgentMessage::TerminalOutput { .. }) {
                    received += 1;
                }
            }
            assert_eq!(received, TERMINAL_WINDOW);
            terminals.ack(id);
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(5), rx.recv()).await,
                Ok(Some(AgentMessage::TerminalOutput { .. }))
            ));
            terminals.close(id);
        }
    }
}
