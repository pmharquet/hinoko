//! Rules on server paths and repository URLs, the same in the hub and the agents.

/// `path` as a clean absolute path, without `.`, `..` or repeated slashes;
/// `..` never goes above the root. `None` when `path` is not absolute.
pub fn normalize(path: &str) -> Option<String> {
    let path = path.trim();
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// The parent of a normalized path; `None` for the root.
pub fn parent_of(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    match path.rfind('/') {
        Some(0) | None => Some("/".into()),
        Some(cut) => Some(path[..cut].into()),
    }
}

/// `name` inside the normalized folder `parent`.
pub fn join(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// Whether `name` can be a folder name: not empty, no slash, not `.` or `..`.
pub fn is_folder_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && name.len() <= 255
}

/// Accepts the URL forms git clones over the network: `https://`, `http://`,
/// `ssh://`, `git://` and `user@host:path`. Never something git would read as
/// an option or a local path.
pub fn is_clone_url(url: &str) -> bool {
    if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_whitespace) {
        return false;
    }
    let scheme = ["https://", "http://", "ssh://", "git://"]
        .iter()
        .any(|s| url.starts_with(s) && url.len() > s.len());
    let scp = url
        .split_once(':')
        .is_some_and(|(host, path)| host.contains('@') && !host.contains('/') && !path.is_empty());
    scheme || scp
}

/// `url` without the user and password of its authority, so it is safe to
/// show or record. A plain SSH user (`ssh://git@host`, `git@host:path`) is not
/// a secret and stays.
pub fn strip_credentials(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    match authority.rsplit_once('@') {
        Some((user, host)) if scheme.starts_with("http") || user.contains(':') => {
            format!("{scheme}://{host}{path}")
        }
        _ => url.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize("/").unwrap(), "/");
        assert_eq!(normalize("/srv//app/").unwrap(), "/srv/app");
        assert_eq!(normalize("/srv/./app/../web").unwrap(), "/srv/web");
        assert_eq!(normalize("/../../etc").unwrap(), "/etc");
        assert!(normalize("srv/app").is_none());
        assert!(normalize("").is_none());
    }

    #[test]
    fn parents_and_joins() {
        assert_eq!(parent_of("/"), None);
        assert_eq!(parent_of("/srv").as_deref(), Some("/"));
        assert_eq!(parent_of("/srv/app").as_deref(), Some("/srv"));
        assert_eq!(join("/", "srv"), "/srv");
        assert_eq!(join("/srv", "app"), "/srv/app");
    }

    #[test]
    fn folder_names() {
        assert!(is_folder_name("my-app"));
        for name in ["", ".", "..", "a/b", "a\\b"] {
            assert!(!is_folder_name(name), "{name}");
        }
    }

    #[test]
    fn strips_credentials() {
        assert_eq!(
            strip_credentials("https://user:secret@github.com/a/b.git"),
            "https://github.com/a/b.git"
        );
        assert_eq!(
            strip_credentials("https://token@github.com/a/b"),
            "https://github.com/a/b"
        );
        assert_eq!(
            strip_credentials("ssh://git@host/a.git"),
            "ssh://git@host/a.git"
        );
        assert_eq!(
            strip_credentials("git@github.com:a/b.git"),
            "git@github.com:a/b.git"
        );
        assert_eq!(
            strip_credentials("https://github.com/a"),
            "https://github.com/a"
        );
    }

    #[test]
    fn clone_urls() {
        for url in [
            "https://github.com/user/repo.git",
            "http://git.local/repo",
            "ssh://git@host:22/repo.git",
            "git@github.com:user/repo.git",
            "git://host/repo",
        ] {
            assert!(is_clone_url(url), "{url}");
        }
        for url in [
            "",
            "--upload-pack=touch /tmp/x",
            "/srv/repo",
            "file:///srv/repo",
            "https://",
            "host:repo",
            "https://host/a b",
        ] {
            assert!(!is_clone_url(url), "{url}");
        }
    }
}
