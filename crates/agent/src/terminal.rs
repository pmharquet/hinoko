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
    crate::settings::is_on(ENABLED_VAR)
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
mod tests;
