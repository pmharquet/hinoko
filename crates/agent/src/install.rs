//! Where hinoko itself is installed on this server, when this agent runs from
//! its Docker Compose project: the hub then follows that folder as the
//! built-in hinoko project.

use std::path::Path;

use crate::files::{self, HostFs};

/// Writes a new random key to `HINOKO_LOCAL_KEY_FILE`, in the volume this
/// agent shares with its own hub: the hub, reading it back, knows the agent
/// that sends it runs next to it. None without the variable, or on failure.
pub fn write_local_key() -> Option<String> {
    let file = std::env::var("HINOKO_LOCAL_KEY_FILE")
        .ok()
        .filter(|f| !f.trim().is_empty())?;
    let key = uuid::Uuid::new_v4().simple().to_string();
    match write_key(Path::new(file.trim()), &key) {
        Ok(()) => Some(key),
        Err(err) => {
            tracing::warn!(%file, %err, "cannot write the local key");
            None
        }
    }
}

fn write_key(file: &Path, key: &str) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(file, key)
}

/// Label Docker Compose puts on its containers: the folder it ran from.
const WORKING_DIR_LABEL: &str = "com.docker.compose.project.working_dir";

/// The hinoko checkout on this server, as a path of the server (not of the
/// container): `HINOKO_INSTALL_DIR`, else the Compose project of this agent's
/// own container. Only a folder holding a git repository counts.
pub async fn detect(fs: &HostFs) -> Option<String> {
    let dir = match std::env::var("HINOKO_INSTALL_DIR") {
        Ok(dir) if !dir.trim().is_empty() => dir.trim().to_owned(),
        _ => compose_dir(fs).await?,
    };
    files::is_repo(&fs.resolve(&dir).ok()?).then_some(dir)
}

/// The Compose working directory of the container this agent runs in, asked
/// from the server's Docker daemon (its socket, through the mounted root).
#[cfg(unix)]
async fn compose_dir(fs: &HostFs) -> Option<String> {
    use std::time::Duration;
    // A container's hostname is its short id, unless set otherwise.
    let id = std::fs::read_to_string("/etc/hostname").ok()?;
    let id = id.trim();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let socket = fs.resolve("/var/run/docker.sock").ok()?;
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        docker_get(&socket, &format!("/containers/{id}/json")),
    )
    .await
    .ok()?
    .ok()?;
    working_dir(&body)
}

#[cfg(not(unix))]
async fn compose_dir(_fs: &HostFs) -> Option<String> {
    None
}

/// A plain HTTP/1.0 GET on the Docker socket: the body, when the answer is 200.
#[cfg(unix)]
async fn docker_get(socket: &std::path::Path, path: &str) -> std::io::Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(socket).await?;
    stream
        .write_all(format!("GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n").as_bytes())
        .await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    let (head, body) = answer
        .split_once("\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("malformed answer"))?;
    if !head.starts_with("HTTP/1.0 200") && !head.starts_with("HTTP/1.1 200") {
        return Err(std::io::Error::other("unexpected status"));
    }
    Ok(body.to_owned())
}

#[cfg_attr(not(unix), allow(dead_code))]
fn working_dir(inspect: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(inspect).ok()?;
    let dir = value["Config"]["Labels"][WORKING_DIR_LABEL].as_str()?;
    // A Linux server's path; Docker Desktop's would be the developer's own (`C:\…`).
    dir.starts_with('/').then(|| dir.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_compose_working_dir() {
        let inspect = r#"{"Id":"abc","Config":{"Labels":{"com.docker.compose.project.working_dir":"/opt/hinoko","com.docker.compose.service":"agent"}}}"#;
        assert_eq!(working_dir(inspect).as_deref(), Some("/opt/hinoko"));
        let desktop =
            r#"{"Config":{"Labels":{"com.docker.compose.project.working_dir":"D:\\hinoko"}}}"#;
        assert_eq!(working_dir(desktop), None);
        assert_eq!(working_dir(r#"{"Config":{"Labels":{}}}"#), None);
        assert_eq!(working_dir("not json"), None);
    }
}
