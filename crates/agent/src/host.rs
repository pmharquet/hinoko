//! Read-only looks at the server itself: its files under the mounted root,
//! read as the server would (symbolic links stay under the root), and
//! commands run on it, in a `chroot` into that root like deployment commands,
//! or directly when the agent runs on the server.

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::process::Command;

use crate::deploy;

/// Symbolic links followed at most to resolve one path, as Linux does.
const MAX_LINKS: usize = 40;

/// The bytes read at most of the server's `os-release`, a few hundred on
/// every system.
const MAX_OS_RELEASE: u64 = 64 * 1024;

/// The characters kept at most of the name of the server's system.
const MAX_OS_NAME: usize = 100;

/// Whether the agent sees only its own container: its root is `/` while it
/// runs in a container (the server's root is not mounted).
pub fn sees_own_container(root: &Path) -> bool {
    root == Path::new("/")
        && (Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists())
}

/// Where `path`, absolute on the server, is seen from the agent, its symbolic
/// links followed under `root`: an absolute target such as `/run` stays on
/// the server. None past too many links.
pub fn resolve(root: &Path, path: &str) -> Option<PathBuf> {
    let mut pending: Vec<String> = path.split('/').rev().map(str::to_owned).collect();
    let mut resolved: Vec<String> = Vec::new();
    let mut links = 0;
    while let Some(part) = pending.pop() {
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                resolved.pop();
                continue;
            }
            _ => resolved.push(part),
        }
        let Ok(target) = std::fs::read_link(under(root, &resolved)) else {
            continue;
        };
        links += 1;
        if links > MAX_LINKS {
            return None;
        }
        resolved.pop();
        let target = target.to_string_lossy();
        if target.starts_with('/') {
            resolved.clear();
        }
        pending.extend(target.split('/').rev().map(str::to_owned));
    }
    Some(under(root, &resolved))
}

fn under(root: &Path, parts: &[String]) -> PathBuf {
    parts
        .iter()
        .fold(root.to_path_buf(), |path, part| path.join(part))
}

/// The text of a file of the server; none when it cannot be read.
pub fn read(root: &Path, path: &str) -> Option<String> {
    std::fs::read_to_string(resolve(root, path)?).ok()
}

/// The server's `/etc/os-release`, or the `/usr/lib/os-release` it stands
/// for; none when neither can be read.
pub fn os_release(root: &Path) -> Option<String> {
    ["/etc/os-release", "/usr/lib/os-release"]
        .into_iter()
        .find_map(|path| {
            let file = std::fs::File::open(resolve(root, path)?).ok()?;
            let mut text = Vec::new();
            file.take(MAX_OS_RELEASE).read_to_end(&mut text).ok()?;
            Some(String::from_utf8_lossy(&text).into_owned())
        })
}

/// The name of the server's system, such as "Ubuntu 26.04 LTS", on one short
/// line whatever its `os-release` holds; none when it gives none.
pub fn os_name(root: &Path) -> Option<String> {
    let name: String = shell_value(&os_release(root)?, "PRETTY_NAME")?
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_OS_NAME)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// A `KEY=value` of a shell-style file, its quotes removed.
pub fn shell_value(text: &str, key: &str) -> Option<String> {
    text.lines().rev().find_map(|line| {
        let line = line.trim();
        let (k, v) = line.split_once('=')?;
        (!line.starts_with('#') && k.trim() == key)
            .then(|| v.trim().trim_matches(['"', '\'']).to_owned())
    })
}

/// Whether a file or folder exists on the server.
pub fn exists(root: &Path, path: &str) -> bool {
    resolve(root, path).is_some_and(|p| p.exists())
}

/// The names in a folder of the server, sorted; none when it cannot be read.
pub fn list(root: &Path, dir: &str) -> Vec<String> {
    let Some(local) = resolve(root, dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = std::fs::read_dir(local)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// The files of the server matching `pattern`, an absolute path whose last
/// part may hold `*` and `?`, with their text, sorted by name.
pub fn glob(root: &Path, pattern: &str) -> Vec<(String, String)> {
    let (dir, name) = pattern.rsplit_once('/').unwrap_or(("", pattern));
    if !name.contains(['*', '?']) {
        return read(root, pattern)
            .map(|text| vec![(pattern.to_owned(), text)])
            .unwrap_or_default();
    }
    let dir = if dir.is_empty() { "/" } else { dir };
    list(root, dir)
        .into_iter()
        .filter(|n| wildcard(name, n))
        .filter_map(|n| {
            let path = format!("{}/{n}", dir.trim_end_matches('/'));
            Some((path.clone(), read(root, &path)?))
        })
        .collect()
}

/// Whether `name` matches `pattern`, where `*` is any run of characters and
/// `?` any one.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some(('*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((c, rest)) => n
                .split_first()
                .is_some_and(|(first, tail)| (*c == '?' || c == first) && go(rest, tail)),
        }
    }
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    go(&p, &n)
}

/// Why a command could not tell.
#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    /// The agent cannot run commands on the server: it sees a volume rather
    /// than a system, or only its own container.
    NotOnHost,
    /// It did not start, failed or took too long: what went wrong.
    Failed(String),
}

/// Where a command runs to run on the server.
#[derive(Debug, PartialEq, Eq)]
enum RunsOn {
    /// In a `chroot` into its mounted root.
    Chroot,
    /// Directly: the agent runs on the server itself.
    Server,
    /// Nowhere: the root is a volume rather than a system (commands kept out
    /// of a chroot, `HINOKO_DEPLOY_CHROOT=false`), or the agent only sees its
    /// own container.
    Nowhere,
}

fn runs_on(root: &Path, chroot: bool) -> RunsOn {
    if chroot {
        RunsOn::Chroot
    } else if root == Path::new("/") && !sees_own_container(root) {
        RunsOn::Server
    } else {
        RunsOn::Nowhere
    }
}

/// What a read-only command printed on the server, when it succeeded. Run
/// like deployment commands: as root, in a `chroot` into the server's root,
/// from a clean environment, without the agent's settings.
pub async fn output(
    root: &Path,
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, CommandError> {
    let mut cmd = match runs_on(root, deploy::use_chroot(root)) {
        RunsOn::Chroot => {
            let mut cmd = Command::new("chroot");
            cmd.arg(root).arg(program);
            cmd
        }
        RunsOn::Server => Command::new(program),
        RunsOn::Nowhere => return Err(CommandError::NotOnHost),
    };
    cmd.args(args)
        .env_clear()
        .env("PATH", deploy::PATH)
        .env("HOME", "/root")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let done = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| CommandError::Failed(format!("{program} took too long")))?
        .map_err(|e| CommandError::Failed(format!("{program}: {e}")))?;
    if !done.status.success() {
        let said = String::from_utf8_lossy(&done.stderr);
        return Err(CommandError::Failed(format!(
            "{program}: {}",
            said.lines().next().unwrap_or("failed")
        )));
    }
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hinoko-host-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn matches_wildcards() {
        assert!(wildcard("*.conf", "50-cloud-init.conf"));
        assert!(wildcard("*.conf", ".conf"));
        assert!(!wildcard("*.conf", "50-cloud-init.conf.bak"));
        assert!(wildcard("sshd_config", "sshd_config"));
        assert!(wildcard("a?c*", "abcdef"));
        assert!(!wildcard("a?c", "ac"));
    }

    #[test]
    fn reads_files_and_globs_under_the_root() {
        let root = scratch("glob");
        std::fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(root.join("etc/ssh/sshd_config.d/b.conf"), "B").unwrap();
        std::fs::write(root.join("etc/ssh/sshd_config.d/a.conf"), "A").unwrap();
        std::fs::write(root.join("etc/ssh/sshd_config.d/c.txt"), "C").unwrap();
        let found = glob(&root, "/etc/ssh/sshd_config.d/*.conf");
        assert_eq!(
            found,
            [
                ("/etc/ssh/sshd_config.d/a.conf".into(), "A".into()),
                ("/etc/ssh/sshd_config.d/b.conf".into(), "B".into())
            ]
        );
        assert!(glob(&root, "/etc/ssh/missing/*.conf").is_empty());
        assert_eq!(
            read(&root, "/etc/../etc/ssh/sshd_config.d/a.conf").as_deref(),
            Some("A")
        );
        assert!(exists(&root, "/etc/ssh"));
        assert!(!exists(&root, "/etc/nope"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn names_the_system_of_the_server() {
        let root = scratch("os-name");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        assert_eq!(os_name(&root), None);
        std::fs::write(
            root.join("usr/lib/os-release"),
            "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\nID=ubuntu\n",
        )
        .unwrap();
        assert_eq!(os_name(&root).as_deref(), Some("Ubuntu 26.04 LTS"));
        let etc = |text: &[u8]| std::fs::write(root.join("etc/os-release"), text).unwrap();
        etc(b"PRETTY_NAME='Alpine Linux v3.23'\n");
        assert_eq!(os_name(&root).as_deref(), Some("Alpine Linux v3.23"));
        // Whatever the file holds, a short line of text.
        etc(b"PRETTY_NAME=\"My\x1b[31m\0 \xff\rsystem\"\n");
        assert_eq!(os_name(&root).as_deref(), Some("My[31m \u{fffd}system"));
        etc(format!("PRETTY_NAME={}\n", "é".repeat(5000)).as_bytes());
        assert_eq!(os_name(&root).unwrap(), "é".repeat(MAX_OS_NAME));
        etc(b"PRETTY_NAME=\"\"\n");
        assert_eq!(os_name(&root), None);
        etc(&vec![b'#'; 200 * 1024]);
        assert_eq!(os_release(&root).unwrap().len() as u64, MAX_OS_RELEASE);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn keeps_absolute_links_on_the_server() {
        let root = scratch("links");
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::create_dir_all(root.join("var")).unwrap();
        std::fs::write(
            root.join("run/reboot-required"),
            "*** System restart required ***",
        )
        .unwrap();
        // Debian's /var/run is a link to /run: on the server, not in the agent's container.
        std::os::unix::fs::symlink("/run", root.join("var/run")).unwrap();
        assert_eq!(
            resolve(&root, "/var/run/reboot-required").unwrap(),
            root.join("run/reboot-required")
        );
        assert!(exists(&root, "/var/run/reboot-required"));
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
        assert_eq!(resolve(&root, "/loop/x"), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn runs_commands_on_the_server_only() {
        assert_eq!(runs_on(Path::new("/host"), true), RunsOn::Chroot);
        // A root other than `/` with commands kept out of a chroot is a
        // volume (the development stack): nothing runs there.
        assert_eq!(runs_on(Path::new("/host"), false), RunsOn::Nowhere);
    }
}
