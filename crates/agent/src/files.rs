//! The server's file system, as the hub sees it.
//!
//! Paths exchanged with the hub are absolute paths on the server. In a
//! container the server's root is mounted somewhere (`HINOKO_HOST_ROOT`,
//! `/host` with the provided compose files), and every path is resolved under
//! it.

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

use hinoko_protocol::{
    AgentError, DirEntry, DirListing,
    paths::{normalize, parent_of},
};

/// Folders listed at most per directory.
const MAX_ENTRIES: usize = 2_000;

#[derive(Debug, Clone)]
pub struct HostFs {
    root: PathBuf,
}

/// A request failure, sent back to the hub as `AgentReply::Error`.
#[derive(Debug)]
pub struct Failure {
    pub code: AgentError,
    pub message: String,
}

impl Failure {
    pub fn new(code: AgentError, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn io(err: &std::io::Error, path: &str) -> Self {
        let code = match err.kind() {
            ErrorKind::NotFound => AgentError::NotFound,
            ErrorKind::PermissionDenied => AgentError::PermissionDenied,
            ErrorKind::NotADirectory => AgentError::NotADirectory,
            ErrorKind::AlreadyExists => AgentError::AlreadyExists,
            _ => AgentError::Other,
        };
        Self::new(code, format!("{path}: {err}"))
    }
}

impl HostFs {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Where the server's root file system is, seen from the agent.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where `path` (absolute on the server) is, seen from the agent.
    pub fn resolve(&self, path: &str) -> Result<PathBuf, Failure> {
        let normalized = checked(path)?;
        Ok(self.root.join(normalized.trim_start_matches('/')))
    }

    /// The sub-folders of `path`.
    pub fn list_dir(&self, path: &str) -> Result<DirListing, Failure> {
        let path = checked(path)?;
        let local = self.resolve(&path)?;
        let read = std::fs::read_dir(&local).map_err(|e| Failure::io(&e, &path))?;
        let mut entries = Vec::new();
        let mut truncated = false;
        for entry in read.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            // Follows symlinks: a link to a folder is shown as a folder.
            let entry_path = entry.path();
            if !entry_path.is_dir() {
                continue;
            }
            if entries.len() == MAX_ENTRIES {
                truncated = true;
                break;
            }
            entries.push(DirEntry {
                repo: is_repo(&entry_path),
                name,
            });
        }
        entries.sort_by_cached_key(|e| (e.name.starts_with('.'), e.name.to_lowercase()));
        Ok(DirListing {
            parent: parent_of(&path),
            repo: is_repo(&local),
            path,
            entries,
            truncated,
            shared: false,
        })
    }
}

fn checked(path: &str) -> Result<String, Failure> {
    normalize(path).ok_or_else(|| {
        Failure::new(
            AgentError::InvalidPath,
            format!("{path}: not an absolute path"),
        )
    })
}

/// Whether `dir` holds a git repository (a `.git` folder, or a `.git` file for
/// worktrees and submodules).
pub fn is_repo(dir: &Path) -> bool {
    dir.join(".git").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_under_the_root() {
        let fs = HostFs::new(PathBuf::from("/host"));
        assert_eq!(
            fs.resolve("/srv/../../etc").unwrap(),
            PathBuf::from("/host/etc")
        );
        assert_eq!(fs.resolve("/").unwrap(), PathBuf::from("/host/"));
    }
}
