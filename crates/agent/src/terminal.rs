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

// Elsewhere than on Unix no shell starts: most of this module goes unused.
#![cfg_attr(not(unix), allow(dead_code))]

use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

use hinoko_protocol::{AgentMessage, TERMINAL_WINDOW};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::files::HostFs;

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

/// What goes to a shell's terminal, in order.
enum Input {
    Keys(Vec<u8>),
    Resize { cols: u16, rows: u16 },
}

struct Session {
    input: mpsc::Sender<Input>,
    /// Output messages the hub may still receive before its next ack.
    window: Arc<Semaphore>,
    /// Dropping it ends the session.
    _close: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// The terminals of one connection to the hub; dropping it closes them all.
pub struct Terminals {
    fs: HostFs,
    out: mpsc::UnboundedSender<AgentMessage>,
    sessions: HashMap<Uuid, Session>,
}

impl Terminals {
    pub fn new(fs: HostFs, out: mpsc::UnboundedSender<AgentMessage>) -> Self {
        Self {
            fs,
            out,
            sessions: HashMap::new(),
        }
    }

    /// Starts a shell for the terminal `id`; tells the hub `TerminalOpened`,
    /// or `TerminalExit` with the reason it could not.
    pub fn open(&mut self, id: Uuid, cols: u16, rows: u16) {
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

#[cfg(unix)]
async fn stop(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

#[cfg(unix)]
async fn read_output(
    id: Uuid,
    mut pty: pty_process::OwnedReadPty,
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
        // The end of the shell's output reads as an error (EIO) on Linux.
        let mut len = match pty.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        // Whatever else is ready goes in the same message, without waiting.
        while len < buf.len() {
            match pty.read(&mut buf[len..]).now_or_never() {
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
async fn write_input(mut pty: pty_process::OwnedWritePty, mut input: mpsc::Receiver<Input>) {
    use tokio::io::AsyncWriteExt;

    while let Some(item) = input.recv().await {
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

#[cfg(test)]
mod tests {
    use super::*;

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
            (Terminals::new(HostFs::new("/".into()), out), rx)
        }

        #[tokio::test]
        async fn runs_a_shell_in_a_terminal() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 100, 30);
            assert!(matches!(
                rx.recv().await,
                Some(AgentMessage::TerminalOpened { session }) if session == id
            ));
            terminals.input(id, b"stty size; echo \"term=$TERM\"\n".to_vec());
            let text = read_until(&terminals, &mut rx, id, "term=xterm-256color")
                .await
                .unwrap();
            assert!(text.contains("30 100"), "{text}");

            terminals.resize(id, 120, 40);
            terminals.input(id, b"stty size\n".to_vec());
            read_until(&terminals, &mut rx, id, "40 120").await.unwrap();

            terminals.input(id, b"exit 3\n".to_vec());
            let exit = read_until(&terminals, &mut rx, id, "never printed").await;
            assert_eq!(exit, Err(Some(3)));
        }

        #[tokio::test]
        async fn closing_a_terminal_ends_its_shell() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24);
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

        #[tokio::test]
        async fn output_waits_for_acks() {
            let (mut terminals, mut rx) = terminals();
            let id = Uuid::new_v4();
            terminals.open(id, 80, 24);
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
