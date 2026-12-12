//! A project's Compose stack (its volumes and containers), through the server's
//! `docker` command line.
//!
//! Like deployment commands, `docker` runs on the server: in a `chroot` into its
//! root when the agent runs in a container (see `deploy`), else the agent's own.
//! Without a Docker daemon that answers, backups hold the project folder only.

use std::{collections::BTreeMap, process::Stdio, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::{deploy, files::HostFs};

/// Longest a quick command may take (version, config, inspect).
const TIMEOUT: Duration = Duration::from_secs(60);
/// Longest stopping or starting containers may take.
const CONTAINERS_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Runs `$2…` in the folder `$1`.
const SCRIPT: &str = r#"cd -- "$1" && shift && exec "$@""#;
/// Files Docker Compose reads a project from.
const COMPOSE_FILES: [&str; 4] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];
/// Labels Docker Compose puts on what it creates.
const PROJECT_LABEL: &str = "com.docker.compose.project";
const WORKING_DIR_LABEL: &str = "com.docker.compose.project.working_dir";

/// A named Docker volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub name: String,
    /// Its labels, to create it again as Compose did when it is gone.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Where its data is, a path on the server.
    #[serde(skip)]
    pub mountpoint: String,
}

/// The Compose project of a folder: its name and its own named volumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeProject {
    pub name: String,
    /// Full names (`<project>_<key>` unless named), external ones left out.
    pub volumes: Vec<String>,
}

pub struct Compose<'a> {
    fs: &'a HostFs,
    chroot: bool,
}

impl<'a> Compose<'a> {
    /// The server's Docker, when its daemon answers.
    pub async fn connect(fs: &'a HostFs) -> Option<Self> {
        let docker = Self {
            fs,
            chroot: deploy::use_chroot(fs.root()),
        };
        let version = docker
            .run(
                None,
                &["version", "--format", "{{.Server.Version}}"],
                TIMEOUT,
            )
            .await
            .ok()?;
        (!version.trim().is_empty()).then_some(docker)
    }

    /// The Compose project of the folder at `path`: none without a Compose
    /// file in it, an error with what Compose said when it cannot read it.
    pub async fn compose_project(&self, path: &str) -> Result<Option<ComposeProject>, String> {
        let dir = self.fs.resolve(path).map_err(|f| f.message)?;
        if !COMPOSE_FILES.iter().any(|f| dir.join(f).is_file()) {
            return Ok(None);
        }
        let config = self
            .run(
                Some(path),
                &["compose", "config", "--format", "json"],
                TIMEOUT,
            )
            .await?;
        parse_compose_config(&config)
            .map(Some)
            .ok_or_else(|| "unexpected output of docker compose config".to_owned())
    }

    /// The volumes among `names` that exist, with their mount points.
    pub async fn volumes(&self, project: &ComposeProject) -> Result<Vec<Volume>, String> {
        let filter = format!("label={PROJECT_LABEL}={}", project.name);
        let existing = self
            .run(
                None,
                &["volume", "ls", "--quiet", "--filter", &filter],
                TIMEOUT,
            )
            .await?;
        let existing: Vec<&str> = existing.lines().map(str::trim).collect();
        let names: Vec<&str> = project
            .volumes
            .iter()
            .map(String::as_str)
            .filter(|n| existing.contains(n))
            .collect();
        self.inspect(&names).await
    }

    /// The volumes `names`, all of which must exist.
    async fn inspect(&self, names: &[&str]) -> Result<Vec<Volume>, String> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["volume", "inspect"];
        args.extend_from_slice(names);
        let json = self.run(None, &args, TIMEOUT).await?;
        parse_volumes(&json).ok_or_else(|| "unexpected output of docker volume inspect".to_owned())
    }

    /// The volume `volume.name`, created with its labels when it is gone.
    pub async fn volume_or_create(&self, volume: &Volume) -> Result<Volume, String> {
        if let Ok(mut found) = self.inspect(&[&volume.name]).await
            && let Some(found) = found.pop()
        {
            return Ok(found);
        }
        let labels: Vec<String> = volume
            .labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let mut args = vec!["volume", "create"];
        for label in &labels {
            args.extend_from_slice(&["--label", label]);
        }
        args.push(&volume.name);
        self.run(None, &args, TIMEOUT).await?;
        self.inspect(&[&volume.name])
            .await?
            .pop()
            .ok_or_else(|| format!("volume {} cannot be created", volume.name))
    }

    /// The running containers of the folder at `path` (Compose started them
    /// there) or of the Compose project `project`, but the agent's own.
    pub async fn running(&self, path: &str, project: Option<&str>) -> Result<Vec<String>, String> {
        let mut filters = vec![format!("label={WORKING_DIR_LABEL}={path}")];
        if let Some(project) = project {
            filters.push(format!("label={PROJECT_LABEL}={project}"));
        }
        let own = own_container();
        let mut ids: Vec<String> = Vec::new();
        for filter in &filters {
            let found = self
                .run(
                    None,
                    &["ps", "--quiet", "--no-trunc", "--filter", filter],
                    TIMEOUT,
                )
                .await?;
            for id in found.lines().map(str::trim).filter(|id| !id.is_empty()) {
                let own = own.as_deref().is_some_and(|own| id.starts_with(own));
                if !own && !ids.iter().any(|i| i == id) {
                    ids.push(id.to_owned());
                }
            }
        }
        Ok(ids)
    }

    pub async fn stop(&self, ids: &[String]) -> Result<(), String> {
        self.containers("stop", ids).await
    }

    pub async fn start(&self, ids: &[String]) -> Result<(), String> {
        self.containers("start", ids).await
    }

    async fn containers(&self, action: &str, ids: &[String]) -> Result<(), String> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut args = vec![action];
        args.extend(ids.iter().map(String::as_str));
        self.run(None, &args, CONTAINERS_TIMEOUT).await.map(drop)
    }

    /// `docker args…`, in the folder `dir` (a path on the server) when given:
    /// its output, or what it printed when it failed.
    async fn run(
        &self,
        dir: Option<&str>,
        args: &[&str],
        timeout: Duration,
    ) -> Result<String, String> {
        let mut cmd = if self.chroot {
            let mut cmd = Command::new("chroot");
            cmd.arg(self.fs.root())
                .args(["/bin/sh", "-c", SCRIPT, "sh", dir.unwrap_or("/"), "docker"])
                .env_clear()
                .env("PATH", deploy::PATH)
                .env("HOME", "/root");
            cmd
        } else {
            let mut cmd = Command::new("docker");
            if let Some(dir) = dir {
                cmd.current_dir(self.fs.resolve(dir).map_err(|f| f.message)?);
            }
            cmd
        };
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| format!("docker {} took too long", args[0]))?
            .map_err(|e| format!("cannot run docker: {e}"))?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lines: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
        let start = lines.len().saturating_sub(3);
        Err(lines[start..].join("\n"))
    }
}

/// The id of the container this agent runs in (its hostname, unless set
/// otherwise): never stopped by a restore, which it is running.
fn own_container() -> Option<String> {
    let id = std::fs::read_to_string("/etc/hostname").ok()?;
    let id = id.trim();
    (id.len() >= 12 && id.chars().all(|c| c.is_ascii_hexdigit())).then(|| id.to_owned())
}

/// The name and own volumes of `docker compose config --format json`.
fn parse_compose_config(json: &str) -> Option<ComposeProject> {
    let config: serde_json::Value = serde_json::from_str(json).ok()?;
    let name = config["name"].as_str()?.to_owned();
    let mut volumes: Vec<String> = config["volumes"]
        .as_object()
        .map(|volumes| {
            volumes
                .iter()
                .filter(|(_, v)| !v["external"].as_bool().unwrap_or(false))
                .map(|(key, v)| {
                    v["name"]
                        .as_str()
                        .map_or_else(|| format!("{name}_{key}"), str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    volumes.sort();
    volumes.dedup();
    Some(ComposeProject { name, volumes })
}

/// The volumes of `docker volume inspect`.
fn parse_volumes(json: &str) -> Option<Vec<Volume>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Inspected {
        name: String,
        mountpoint: String,
        #[serde(default)]
        labels: Option<BTreeMap<String, String>>,
    }
    let inspected: Vec<Inspected> = serde_json::from_str(json).ok()?;
    Some(
        inspected
            .into_iter()
            .map(|v| Volume {
                name: v.name,
                labels: v.labels.unwrap_or_default(),
                mountpoint: v.mountpoint,
            })
            .collect(),
    )
}

/// A name Docker accepts for a volume: also safe as a folder name in an archive.
pub fn is_volume_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_own_volumes_of_a_compose_project() {
        let config = r#"{"name":"shop","services":{},"volumes":{
            "db":{"name":"shop_db"},
            "cache":{},
            "shared":{"name":"common","external":true},
            "named":{"name":"custom-data"}}}"#;
        assert_eq!(
            parse_compose_config(config),
            Some(ComposeProject {
                name: "shop".into(),
                volumes: vec!["custom-data".into(), "shop_cache".into(), "shop_db".into()],
            })
        );
        let none = parse_compose_config(r#"{"name":"web","services":{}}"#).unwrap();
        assert!(none.volumes.is_empty());
        assert_eq!(parse_compose_config("not json"), None);
    }

    #[test]
    fn reads_inspected_volumes() {
        let json = r#"[{"CreatedAt":"2026-01-01T00:00:00Z","Driver":"local",
            "Labels":{"com.docker.compose.project":"shop","com.docker.compose.volume":"db"},
            "Mountpoint":"/var/lib/docker/volumes/shop_db/_data","Name":"shop_db","Scope":"local"},
            {"Labels":null,"Mountpoint":"/var/lib/docker/volumes/x/_data","Name":"x"}]"#;
        let volumes = parse_volumes(json).unwrap();
        assert_eq!(volumes[0].name, "shop_db");
        assert_eq!(
            volumes[0].mountpoint,
            "/var/lib/docker/volumes/shop_db/_data"
        );
        assert_eq!(volumes[0].labels["com.docker.compose.volume"], "db");
        assert!(volumes[1].labels.is_empty());
    }

    #[test]
    fn accepts_only_docker_volume_names() {
        assert!(is_volume_name("shop_db"));
        assert!(is_volume_name("a.b-c_1"));
        for bad in ["", "..", ".hidden", "a/b", "_x", "a b", "é"] {
            assert!(!is_volume_name(bad), "{bad}");
        }
    }
}
