//! Where hinoko itself is installed on this server, when this agent runs from
//! its Docker Compose project: the hub then follows that folder as the
//! built-in hinoko project.

use std::{path::Path, time::Duration};

use hinoko_protocol::ContainerInfo;

use crate::{
    docker::Docker,
    files::{self, HostFs},
};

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

/// The hinoko checkout on this server, as a path of the server (not of the
/// container): `HINOKO_INSTALL_DIR`, else the Compose project of this agent's
/// own container. Only a folder holding a git repository counts.
pub async fn detect(fs: &HostFs, docker: &Docker) -> Option<String> {
    let dir = match std::env::var("HINOKO_INSTALL_DIR") {
        Ok(dir) if !dir.trim().is_empty() => dir.trim().to_owned(),
        _ => compose_dir(docker).await?,
    };
    files::is_repo(&fs.resolve(&dir).ok()?).then_some(dir)
}

/// The Compose project of the container this agent runs in: its containers
/// are hinoko's own, even when Compose ran from another folder than the
/// install.
pub async fn compose_project(docker: &Docker) -> Option<String> {
    own_container(docker).await?.compose_project
}

/// The Compose working directory of the container this agent runs in, asked
/// from the server's Docker daemon.
async fn compose_dir(docker: &Docker) -> Option<String> {
    server_path(own_container(docker).await?.working_dir?)
}

/// This agent's own container, asked from the server's Docker daemon.
async fn own_container(docker: &Docker) -> Option<ContainerInfo> {
    let id = own_id()?;
    tokio::time::timeout(Duration::from_secs(5), docker.get(&id))
        .await
        .ok()?
        .ok()
}

/// The short id of the container this agent runs in, when it may run in one:
/// a container's hostname is its short id, unless set otherwise.
pub fn own_id() -> Option<String> {
    let id = std::fs::read_to_string("/etc/hostname").ok()?;
    let id = id.trim();
    (!id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit())).then(|| id.to_owned())
}

/// A Linux server's path; Docker Desktop's would be the developer's own (`C:\…`).
fn server_path(dir: String) -> Option<String> {
    dir.starts_with('/').then_some(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_server_paths() {
        assert_eq!(
            server_path("/opt/hinoko".into()).as_deref(),
            Some("/opt/hinoko")
        );
        assert_eq!(server_path("D:\\hinoko".into()), None);
    }
}
