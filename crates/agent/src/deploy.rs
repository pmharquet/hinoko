//! Runs a project's deployment commands on the server and streams their output.
//!
//! In a container (`HINOKO_HOST_ROOT` other than `/`) the commands run in a
//! `chroot` into the server's root, as root: `docker compose` and the rest see
//! the server's own paths and tools, not the agent's container. Setting
//! `HINOKO_DEPLOY_CHROOT=false` runs them in the agent's own system instead
//! (the development stack, whose "server" is a bare volume).

use std::{path::Path, process::Stdio, time::Duration};

use hinoko_protocol::{AgentError, AgentMessage, CommandFailure};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    sync::mpsc,
};
use uuid::Uuid;

use crate::files::{Failure, HostFs};

/// Longest a single command may run.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How often output is sent to the hub while a command runs.
const FLUSH_EVERY: Duration = Duration::from_millis(300);
/// Runs the command in the project folder; `$1` is the folder, `$2` the command,
/// so neither needs quoting.
const SCRIPT: &str = r#"cd -- "$1" && eval "$2""#;
/// The PATH a login shell starts from, before the server's profile extends it.
pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub async fn run(
    fs: &HostFs,
    deployment: Uuid,
    path: &str,
    commands: &[String],
    out: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<Option<CommandFailure>, Failure> {
    let dir = fs.resolve(path)?;
    if !dir.is_dir() {
        return Err(Failure::new(
            AgentError::NotFound,
            format!("{path} does not exist"),
        ));
    }
    let log = |text: String| {
        let _ = out.send(AgentMessage::DeployLog { deployment, text });
    };
    // In the chroot the server's own path, otherwise the agent's view of it.
    let chroot = use_chroot(fs.root());
    let workdir = if chroot {
        path.to_owned()
    } else {
        dir.to_string_lossy().into_owned()
    };
    for (index, command) in commands.iter().enumerate() {
        log(format!("$ {command}\n"));
        let exit = run_one(chroot.then_some(fs.root()), &workdir, command, &log).await?;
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

/// Whether commands (and terminals) run in a chroot into the server's root.
pub fn use_chroot(root: &Path) -> bool {
    let wanted = std::env::var("HINOKO_DEPLOY_CHROOT")
        .map(|v| !matches!(v.trim(), "0" | "false" | "no"))
        .unwrap_or(true);
    wanted && root != Path::new("/")
}

/// The agent's settings and credentials, kept from the commands and shells it runs.
pub fn is_secret(name: &str) -> bool {
    name.starts_with("HINOKO_") || name == "DATABASE_URL"
}

/// One command, in `chroot` when given; its exit code, none when it was stopped.
async fn run_one(
    chroot: Option<&Path>,
    path: &str,
    command: &str,
    log: &impl Fn(String),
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
    let mut child = cmd
        .spawn()
        .map_err(|e| Failure::new(AgentError::Other, format!("cannot run the command: {e}")))?;

    // Both streams go to one log, in arrival order.
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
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

    let mut pending = Vec::new();
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    let deadline = tokio::time::sleep(COMMAND_TIMEOUT);
    tokio::pin!(deadline);
    let mut open = true;
    let status = loop {
        tokio::select! {
            chunk = rx.recv(), if open => match chunk {
                Some(chunk) => pending.extend_from_slice(&chunk),
                None => open = false,
            },
            _ = tick.tick() => flush(&mut pending, log, false),
            status = child.wait(), if !open => break status.ok(),
            () = &mut deadline => {
                let _ = child.kill().await;
                flush(&mut pending, log, true);
                log(format!("\n[stopped after {} min]\n", COMMAND_TIMEOUT.as_secs() / 60));
                return Ok(None);
            }
        }
    };
    flush(&mut pending, log, true);
    Ok(status.and_then(|s| s.code()))
}

async fn forward(mut stream: impl AsyncRead + Unpin, tx: mpsc::UnboundedSender<Vec<u8>>) {
    let mut buf = vec![0; 8192];
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
            break;
        }
    }
}

/// Sends what is pending; keeps an incomplete UTF-8 character for later
/// unless this is the end.
fn flush(pending: &mut Vec<u8>, log: &impl Fn(String), end: bool) {
    if pending.is_empty() {
        return;
    }
    let complete = match std::str::from_utf8(pending) {
        Ok(_) => pending.len(),
        Err(e) if e.error_len().is_none() && !end => e.valid_up_to(),
        Err(_) => pending.len(),
    };
    if complete == 0 {
        return;
    }
    let rest = pending.split_off(complete);
    log(String::from_utf8_lossy(pending).into_owned());
    *pending = rest;
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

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
        let sent = Mutex::new(Vec::new());
        let log = |text: String| sent.lock().unwrap().push(text);
        let mut pending = "é".as_bytes()[..1].to_vec();
        flush(&mut pending, &log, false);
        assert!(sent.lock().unwrap().is_empty());
        pending.push("é".as_bytes()[1]);
        pending.extend_from_slice(b"!");
        flush(&mut pending, &log, false);
        assert_eq!(*sent.lock().unwrap(), ["é!"]);
        assert!(pending.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_commands_until_one_fails() {
        let dir = std::env::temp_dir().join(format!("hinoko-deploy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fs = HostFs::new("/".into());
        let (out, mut rx) = mpsc::unbounded_channel();
        let commands = ["echo one", "pwd; echo two >&2", "exit 3", "echo never"].map(String::from);
        let failed = run(&fs, Uuid::nil(), dir.to_str().unwrap(), &commands, &out)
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
}
