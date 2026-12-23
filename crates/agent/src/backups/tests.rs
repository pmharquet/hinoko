use super::*;

/// A server root in a temporary folder.
struct Server {
    root: PathBuf,
    fs: HostFs,
}

impl Server {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("hinoko-backups-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        Self {
            fs: HostFs::new(root.clone()),
            root,
        }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Every file under `dir` with its content; links as `-> target`.
fn contents(dir: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                found.push((rel, format!("-> {}", target.display())));
            } else if meta.is_dir() {
                found.push((format!("{rel}/"), String::new()));
                pending.push(path);
            } else {
                found.push((rel, fs::read_to_string(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

async fn back_up(server: &Server, path: &str) -> (String, u64, FolderOnly) {
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let project = Uuid::new_v4();
    match backup(
        &server.fs,
        &Deployments::default(),
        Uuid::new_v4(),
        project,
        path,
        false,
        &out,
    )
    .await
    .unwrap()
    {
        AgentReply::BackedUp {
            archive,
            size,
            volumes,
            folder_only: Some(folder_only),
            ..
        } => {
            assert!(volumes.is_empty());
            assert!(archive.starts_with(&format!("{DEFAULT_DIR}/{project}/")));
            (archive, size, folder_only)
        }
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn restores_the_folder_as_it_was() {
    let server = Server::new();
    server.write("/srv/app/README.md", "hello");
    server.write("/srv/app/src/main.rs", "fn main() {}");
    server.write("/srv/app/.env", "SECRET=1");
    fs::create_dir_all(server.path("/srv/app/empty")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("src/main.rs", server.path("/srv/app/link")).unwrap();
    let before = contents(&server.path("/srv/app"));

    let (archive, size, folder_only) = back_up(&server, "/srv/app").await;
    assert_eq!(folder_only, FolderOnly::OwnStack);
    let file = server.fs.resolve(&archive).unwrap();
    assert_eq!(fs::metadata(&file).unwrap().len(), size);
    assert!(!file.with_extension("gz.part").exists());

    server.write("/srv/app/README.md", "changed");
    server.write("/srv/app/added.txt", "new");
    fs::remove_dir_all(server.path("/srv/app/src")).unwrap();

    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let reply = restore(
        &server.fs,
        &Deployments::default(),
        Uuid::new_v4(),
        "/srv/app",
        &archive,
        false,
        &out,
    )
    .await
    .unwrap();
    assert!(matches!(reply, AgentReply::Restored));
    assert_eq!(contents(&server.path("/srv/app")), before);
    // Nothing left next to it but the replaced folder, removed in the background.
    let leftovers: Vec<_> = fs::read_dir(server.path("/srv"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "app" && n != ".app.hinoko-replaced")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    assert!(matches!(
        delete(&server.fs, &archive).unwrap(),
        AgentReply::Deleted
    ));
    assert!(!file.exists() && !file.parent().unwrap().exists());
    // Deleting again is fine.
    delete(&server.fs, &archive).unwrap();
}

#[tokio::test]
async fn restores_a_folder_that_was_removed() {
    let server = Server::new();
    server.write("/srv/app/a.txt", "a");
    let (archive, _, _) = back_up(&server, "/srv/app").await;
    fs::remove_dir_all(server.path("/srv/app")).unwrap();
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    restore(
        &server.fs,
        &Deployments::default(),
        Uuid::new_v4(),
        "/srv/app",
        &archive,
        false,
        &out,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read_to_string(server.path("/srv/app/a.txt")).unwrap(),
        "a"
    );
}

#[tokio::test]
async fn a_restore_holds_its_folder_until_it_ends() {
    let server = Server::new();
    server.write("/srv/app/a.txt", "before");
    let (archive, _, _) = back_up(&server, "/srv/app").await;
    server.write("/srv/app/a.txt", "after");
    let app = server.fs.resolve("/srv/app").unwrap();
    let deployments = Deployments::default();
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let restore = || {
        restore(
            &server.fs,
            &deployments,
            Uuid::nil(),
            "/srv/app",
            &archive,
            false,
            &out,
        )
    };
    let read = || fs::read_to_string(app.join("a.txt")).unwrap();

    // The commands of a deployment the hub lost still run there.
    {
        let _deployment = deployments.claim(&app).unwrap();
        let refused = restore().await.unwrap_err();
        assert_eq!(refused.code, AgentError::DeployRunning);
    }
    assert_eq!(read(), "after");

    // Nothing starts there from its first step to its last.
    let mut running = std::pin::pin!(restore());
    let mut checks = 0;
    let reply = loop {
        tokio::select! {
            biased;
            reply = &mut running => break reply.unwrap(),
            () = tokio::task::yield_now() => {
                let refused = deployments.claim(&app).err().expect("the folder is held");
                assert_eq!(refused.code, AgentError::DeployRunning);
                checks += 1;
            }
        }
    };
    assert!(matches!(reply, AgentReply::Restored) && checks > 0);
    assert_eq!(read(), "before");
    assert!(deployments.claim(&app).is_ok());
}

#[tokio::test]
async fn refuses_a_backup_while_a_restore_replaces_its_folder() {
    let server = Server::new();
    server.write("/srv/app/a.txt", "before");
    server.write("/srv/app/api/b.txt", "b");
    server.write("/srv/other/c.txt", "c");
    let (archive, _, _) = back_up(&server, "/srv/app").await;
    let deployments = Deployments::default();
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let project = Uuid::new_v4();
    let back_up = |path: &'static str| {
        backup(
            &server.fs,
            &deployments,
            Uuid::new_v4(),
            project,
            path,
            false,
            &out,
        )
    };

    // From the restore's first step to its last, the folder away or not.
    {
        let mut running = std::pin::pin!(restore(
            &server.fs,
            &deployments,
            Uuid::nil(),
            "/srv/app",
            &archive,
            false,
            &out,
        ));
        let mut checks = 0;
        let reply = loop {
            tokio::select! {
                biased;
                reply = &mut running => break reply.unwrap(),
                () = tokio::task::yield_now() => {
                    let refused = back_up("/srv/app").await.unwrap_err();
                    assert_eq!(refused.code, AgentError::DeployRunning);
                    checks += 1;
                }
            }
        };
        assert!(matches!(reply, AgentReply::Restored) && checks > 0);
    }
    back_up("/srv/app").await.unwrap();

    // So are the folders around it and inside it, but no other one.
    let app = server.fs.resolve("/srv/app").unwrap();
    {
        let _restore = deployments.claim_whole(&app).unwrap();
        fs::rename(&app, server.path("/srv/away")).unwrap();
        for path in ["/srv", "/srv/app", "/srv/app/api"] {
            let refused = back_up(path).await.unwrap_err();
            assert_eq!(refused.code, AgentError::DeployRunning, "{path}");
        }
        fs::rename(server.path("/srv/away"), &app).unwrap();
        back_up("/srv/other").await.unwrap();
    }

    // A deployment refuses no backup.
    let _deployment = deployments.claim(&app).unwrap();
    for path in ["/srv", "/srv/app", "/srv/app/api"] {
        back_up(path).await.unwrap();
    }
}

#[tokio::test]
async fn refuses_a_restore_of_what_a_backup_reads() {
    let server = Server::new();
    server.write("/srv/app/a.txt", "before");
    let (archive, _, _) = back_up(&server, "/srv/app").await;
    server.write("/srv/app/a.txt", "after");
    let deployments = Deployments::default();
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let id = Uuid::new_v4();
    for path in ["/srv", "/srv/app"] {
        let running = backup(&server.fs, &deployments, id, id, path, false, &out);
        let mut running = std::pin::pin!(running);
        let mut refusals = 0;
        let reply = loop {
            tokio::select! {
                biased;
                reply = &mut running => break reply.unwrap(),
                () = tokio::task::yield_now() => {
                    let app = "/srv/app/";
                    let restore = restore(&server.fs, &deployments, id, app, &archive, false, &out);
                    // Let in once the files are read, just before the backup ends.
                    if let Err(refused) = restore.await {
                        assert_eq!(refused.code, AgentError::BackupRunning);
                        refusals += 1;
                    }
                }
            }
        };
        assert!(matches!(reply, AgentReply::BackedUp { .. }) && refusals > 0);
    }
}

/// A backup whose task was dropped still reads the files on its own thread.
#[tokio::test]
async fn a_backup_holds_its_folder_as_long_as_it_reads() {
    let server = Server::new();
    server.write("/srv/app/a.txt", "a");
    let big = File::create(server.path("/srv/app/big.bin")).unwrap();
    big.set_len(64 << 20).unwrap();
    let app = server.fs.resolve("/srv/app").unwrap();
    let deployments = Deployments::default();
    let (out, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn({
        let (fs, deployments) = (server.fs.clone(), deployments.clone());
        async move {
            let id = Uuid::nil();
            backup(&fs, &deployments, id, id, "/srv/app", false, &out).await
        }
    });
    rx.recv().await.expect("the backup reads");
    task.abort();
    let _ = task.await;
    while let Err(refused) = deployments.claim_whole(&app) {
        assert_eq!(refused.code, AgentError::BackupRunning);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let written: Vec<_> = fs::read_dir(server.path(&format!("{DEFAULT_DIR}/{}", Uuid::nil())))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        matches!(&written[..], [name] if name.ends_with(ARCHIVE_EXTENSION)),
        "{written:?}"
    );
}

/// Two Compose projects of the same name share their volumes.
#[tokio::test]
async fn refuses_a_restore_of_a_volume_a_backup_reads() {
    let server = Server::new();
    server.write("/srv/b/app/keep.txt", "kept");
    let volume = Volume {
        name: "app_db".into(),
        labels: std::collections::BTreeMap::new(),
        mountpoint: "/var/lib/docker/volumes/app_db/_data".into(),
    };
    let archive = forge_with(&server, vec![volume.clone()], &[]);
    let deployments = Deployments::default();
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let code = async |path, stack| {
        let id = Uuid::nil();
        restore(&server.fs, &deployments, id, path, &archive, stack, &out)
            .await
            .err()
            .map(|refused| refused.code)
    };

    let a = server.fs.resolve("/srv/a/app").unwrap();
    let backup = deployments.claim_read(&a).unwrap();
    backup.add_volumes(["app_db"]).unwrap();
    volume_folders(&server.fs, &backup, std::slice::from_ref(&volume)).unwrap();
    // Before the volume is looked for in Docker, or created: there is none here.
    let refused = code("/srv/b/app", true).await;
    assert_eq!(refused, Some(AgentError::BackupRunning));
    // A project around the volume's folder.
    let refused = code("/var/lib/docker", false).await;
    assert_eq!(refused, Some(AgentError::BackupRunning));
    drop(backup);
    assert_eq!(code("/srv/b/app", true).await, Some(AgentError::Other));
    let kept = fs::read_to_string(server.path("/srv/b/app/keep.txt")).unwrap();
    assert_eq!(kept, "kept");
    // Nothing stays held after a restore that failed.
    let again = deployments.claim_read(&a).unwrap();
    again.add_volumes(["app_db"]).unwrap();
}

#[tokio::test]
async fn reports_progress_and_skips_its_own_folder() {
    let server = Server::new();
    // A project holding the backup folder: it is not archived into itself.
    server.write("/var/data.txt", "0123456789");
    server.write("/var/backups/hinoko/old/x.tar.gz", "old backup");
    let (out, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let deployments = Deployments::default();
    let reply = backup(
        &server.fs,
        &deployments,
        Uuid::nil(),
        Uuid::nil(),
        "/var",
        false,
        &out,
    )
    .await
    .unwrap();
    let AgentReply::BackedUp { archive, .. } = reply else {
        panic!("not backed up")
    };
    drop(out);
    let mut last = None;
    while let Some(AgentMessage::BackupProgress { done, total, .. }) = rx.recv().await {
        last = Some((done, total));
    }
    assert_eq!(last, Some((10, 10)));
    let names = archive_names(&server.fs.resolve(&archive).unwrap());
    assert_eq!(names[0], MANIFEST);
    assert!(names.iter().any(|n| n == "folder/data.txt"));
    assert!(!names.iter().any(|n| n.contains("hinoko/")), "{names:?}");

    // The backup folder would go away with the folder: refused.
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let refused = restore(
        &server.fs,
        &deployments,
        Uuid::nil(),
        "/var",
        &archive,
        false,
        &out,
    )
    .await;
    assert!(matches!(
        refused,
        Err(Failure {
            code: AgentError::InvalidPath,
            ..
        })
    ));
}

#[tokio::test]
async fn stops_when_the_hub_is_gone() {
    let server = Server::new();
    server.write("/srv/app/big.bin", &"x".repeat(200_000));
    let (out, rx) = tokio::sync::mpsc::unbounded_channel();
    drop(rx);
    let result = backup(
        &server.fs,
        &Deployments::default(),
        Uuid::nil(),
        Uuid::nil(),
        "/srv/app",
        false,
        &out,
    )
    .await;
    assert!(result.is_err());
    let folder = server.path(&format!("{DEFAULT_DIR}/{}", Uuid::nil()));
    assert_eq!(
        fs::read_dir(&folder).unwrap().count(),
        0,
        "no partial file left"
    );

    // One left by an agent killed mid-backup goes with the next backup.
    let leftover = folder.join("20260101-000000-x.tar.gz.part");
    fs::write(&leftover, "half").unwrap();
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    backup(
        &server.fs,
        &Deployments::default(),
        Uuid::new_v4(),
        Uuid::nil(),
        "/srv/app",
        false,
        &out,
    )
    .await
    .unwrap();
    assert!(!leftover.exists());
}

fn archive_names(file: &Path) -> Vec<String> {
    let mut tar = open_archive(file).unwrap();
    tar.entries()
        .unwrap()
        .map(|e| {
            e.unwrap()
                .path()
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect()
}

/// Writes an archive made of `entries` (name, type, data or link target)
/// where a backup of `/srv/app` would be.
fn forge(server: &Server, entries: &[(&str, EntryType, &str)]) -> String {
    forge_with(server, Vec::new(), entries)
}

/// `forge`, of a backup that holds `volumes`.
fn forge_with(
    server: &Server,
    volumes: Vec<Volume>,
    entries: &[(&str, EntryType, &str)],
) -> String {
    let archive = format!("{DEFAULT_DIR}/{}/forged.tar.gz", Uuid::nil());
    let file = server.fs.resolve(&archive).unwrap();
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let mut tar = Builder::new(GzEncoder::new(
        File::create(&file).unwrap(),
        Compression::fast(),
    ));
    let manifest = serde_json::to_vec(&Manifest {
        format: FORMAT,
        path: "/srv/app".into(),
        created_at: String::new(),
        bytes: 0,
        compose_project: None,
        volumes,
    })
    .unwrap();
    let mut header = Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o600);
    tar.append_data(&mut header, MANIFEST, manifest.as_slice())
        .unwrap();
    for (name, kind, data) in entries {
        // Raw names, as a forged archive would have them (`set_path` refuses `..`).
        let mut header = Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_mode(if kind.is_dir() { 0o755 } else { 0o644 });
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        let old = header.as_old_mut();
        old.name[..name.len()].copy_from_slice(name.as_bytes());
        let link = kind.is_symlink() || kind.is_hard_link();
        if link {
            old.linkname[..data.len()].copy_from_slice(data.as_bytes());
        }
        let body = if link { "" } else { *data };
        header.set_size(body.len() as u64);
        header.set_cksum();
        tar.append(&header, body.as_bytes()).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    archive
}

async fn restore_forged(
    server: &Server,
    entries: &[(&str, EntryType, &str)],
) -> Result<AgentReply, Failure> {
    let archive = forge(server, entries);
    let (out, _rx) = tokio::sync::mpsc::unbounded_channel();
    let deployments = Deployments::default();
    restore(
        &server.fs,
        &deployments,
        Uuid::nil(),
        "/srv/app",
        &archive,
        false,
        &out,
    )
    .await
}

#[tokio::test]
async fn refuses_paths_out_of_the_folder() {
    let server = Server::new();
    server.write("/srv/app/keep.txt", "kept");
    for name in [
        "folder/../../escaped.txt",
        "/folder/abs.txt",
        "folder/a/../../../x",
    ] {
        let result = restore_forged(
            &server,
            &[
                ("folder", EntryType::Directory, ""),
                (name, EntryType::Regular, "evil"),
            ],
        )
        .await;
        assert!(result.is_err(), "{name} accepted");
    }
    // Nothing changed, nothing written outside.
    assert_eq!(
        fs::read_to_string(server.path("/srv/app/keep.txt")).unwrap(),
        "kept"
    );
    assert!(!server.path("/escaped.txt").exists() && !server.path("/srv/escaped.txt").exists());
    assert!(!server.path("/srv/.app.hinoko-restore").exists());
}

#[tokio::test]
async fn refuses_hard_links_and_devices() {
    let server = Server::new();
    server.write("/srv/app/keep.txt", "kept");
    for kind in [EntryType::Link, EntryType::Char, EntryType::Fifo] {
        let result = restore_forged(
            &server,
            &[
                ("folder", EntryType::Directory, ""),
                ("folder/x", kind, "/etc/passwd"),
            ],
        )
        .await;
        assert!(result.is_err(), "{kind:?} accepted");
    }
    assert_eq!(
        fs::read_to_string(server.path("/srv/app/keep.txt")).unwrap(),
        "kept"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn never_writes_through_a_link() {
    let server = Server::new();
    server.write("/srv/app/keep.txt", "kept");
    fs::create_dir_all(server.path("/outside")).unwrap();
    let result = restore_forged(
        &server,
        &[
            ("folder", EntryType::Directory, ""),
            (
                "folder/out",
                EntryType::Symlink,
                server.path("/outside").to_str().unwrap(),
            ),
            ("folder/out/pwned.txt", EntryType::Regular, "evil"),
        ],
    )
    .await;
    assert!(result.is_err());
    assert!(!server.path("/outside/pwned.txt").exists());
    assert_eq!(
        fs::read_to_string(server.path("/srv/app/keep.txt")).unwrap(),
        "kept"
    );

    // A link alone, even pointing outside, is kept as a link.
    restore_forged(
        &server,
        &[
            ("folder", EntryType::Directory, ""),
            ("folder/out", EntryType::Symlink, "/etc"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read_link(server.path("/srv/app/out")).unwrap(),
        Path::new("/etc")
    );
}

#[test]
fn accepts_only_its_own_backups() {
    let fs = HostFs::new(PathBuf::from("/host"));
    let id = Uuid::nil();
    assert_eq!(
        archive_path(&fs, &format!("/var/backups/hinoko/{id}/a.tar.gz")).unwrap(),
        PathBuf::from(format!("/host/var/backups/hinoko/{id}/a.tar.gz"))
    );
    for bad in [
        "/etc/passwd",
        "/var/backups/hinoko/a.tar.gz",
        "/var/backups/hinoko/x/../../../etc/shadow.tar.gz",
        "/var/backups/hinoko/x/y/z.tar.gz",
        "/var/backups/hinoko/x/notes.txt",
        "/var/backups/hinoko/x/.tar.gz",
        "/var/backups/hinoko-other/x/a.tar.gz",
        "relative/a.tar.gz",
    ] {
        assert!(archive_path(&fs, bad).is_err(), "{bad}");
    }
}

#[test]
fn accepts_the_hub_s_dumps() {
    let fs = HostFs::new(PathBuf::from("/host"));
    assert_eq!(
        archive_path(&fs, "/var/backups/hinoko/hub/20261214-030000-ab.dump").unwrap(),
        PathBuf::from("/host/var/backups/hinoko/hub/20261214-030000-ab.dump")
    );
    for bad in [
        "/var/backups/hinoko/hub/a.tar.gz",
        "/var/backups/hinoko/hub/a.dump.part",
        "/var/backups/hinoko/hub/.dump",
        "/var/backups/hinoko/x/a.dump",
        "/var/backups/hinoko/hub/x/a.dump",
    ] {
        assert!(archive_path(&fs, bad).is_err(), "{bad}");
    }
}

async fn chunk(fs: &HostFs, archive: &str, offset: u64, length: u32) -> (Vec<u8>, u64) {
    match read(fs, archive, offset, length).await.unwrap() {
        AgentReply::BackupChunk { data, size } => (data, size),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[tokio::test]
async fn sends_a_backup_by_chunks() {
    let server = Server::new();
    let archive = format!("/var/backups/hinoko/{}/a.tar.gz", Uuid::new_v4());
    server.write(&archive, "0123456789");
    assert_eq!(
        chunk(&server.fs, &archive, 0, 4).await,
        (b"0123".to_vec(), 10)
    );
    assert_eq!(
        chunk(&server.fs, &archive, 8, 4).await,
        (b"89".to_vec(), 10)
    );
    assert_eq!(chunk(&server.fs, &archive, 20, 4).await, (Vec::new(), 10));
    let missing = format!("/var/backups/hinoko/{}/b.tar.gz", Uuid::new_v4());
    assert!(matches!(
        read(&server.fs, &missing, 0, 4).await,
        Err(Failure {
            code: AgentError::NotFound,
            ..
        })
    ));
    assert!(matches!(
        read(&server.fs, "/etc/passwd", 0, 4).await,
        Err(Failure {
            code: AgentError::InvalidPath,
            ..
        })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn sends_no_file_through_a_link() {
    let server = Server::new();
    server.write("/etc/shadow", "root:secret");
    let archive = "/var/backups/hinoko/hub/a.dump";
    fs::create_dir_all(server.path("/var/backups/hinoko/hub")).unwrap();
    std::os::unix::fs::symlink(server.path("/etc/shadow"), server.path(archive)).unwrap();
    assert!(read(&server.fs, archive, 0, 100).await.is_err());
}

/// A Docker with one running container, `db1`, of service `db` in
/// Compose project `hinoko`: its `pg_dump` prints `dump` and exits with
/// `exit_code`; its `pg_restore --list` reads its input and exits with 0
/// only when it starts like a dump.
#[cfg(unix)]
mod postgres {
    use std::{
        convert::Infallible,
        sync::{Arc, Mutex},
    };

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{
        Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
    };
    use hyper_util::rt::TokioIo;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    use super::*;

    pub struct Postgres {
        dump: Vec<u8>,
        exit_code: i32,
        /// What `pg_restore` read, once it read it all.
        pub restored: Mutex<Option<Vec<u8>>>,
    }

    pub fn docker(dump: &[u8], exit_code: i32) -> (Docker, Arc<Postgres>) {
        let dir = std::env::temp_dir().join(format!("hinoko-fake-pg-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let pg = Arc::new(Postgres {
            dump: dump.to_vec(),
            exit_code,
            restored: Mutex::new(None),
        });
        let kept = pg.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let pg = kept.clone();
                let service = service_fn(move |request| answer(pg.clone(), request));
                tokio::spawn(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades(),
                );
            }
        });
        (Docker::at(socket), pg)
    }

    /// A frame of Docker's multiplexed output: 1 for stdout, 2 for stderr.
    fn frame(stream: u8, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![stream, 0, 0, 0];
        frame.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(data);
        frame
    }

    fn json(status: u16, body: &str) -> Result<Response<Full<Bytes>>, Infallible> {
        Ok(Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap())
    }

    fn upgraded() -> Result<Response<Full<Bytes>>, Infallible> {
        Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "Upgrade")
            .header("upgrade", "tcp")
            .body(Full::default())
            .unwrap())
    }

    async fn answer(
        pg: Arc<Postgres>,
        mut request: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let call = format!("{} {}", request.method(), request.uri().path());
        let query = request.uri().query().unwrap_or_default().to_owned();
        let upgrade = hyper::upgrade::on(&mut request);
        let body = request.into_body().collect().await.unwrap().to_bytes();
        match call.as_str() {
            "GET /containers/json" => {
                let ours = query.contains("com.docker.compose.project%3Dhinoko%22")
                    && query.contains("com.docker.compose.service%3Ddb%22");
                json(
                    200,
                    if ours {
                        r#"[{"Id":"db1","Names":["/hinoko-db-1"]}]"#
                    } else {
                        "[]"
                    },
                )
            }
            "POST /containers/db1/exec" => {
                let config: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(config["Tty"], false);
                match config["Cmd"][0].as_str() {
                    Some("pg_dump") => {
                        assert_eq!(
                            config["Cmd"],
                            serde_json::json!([
                                "pg_dump",
                                "--format=custom",
                                "--username",
                                "hinoko",
                                "--dbname",
                                "hinoko"
                            ])
                        );
                        json(201, r#"{"Id":"dump"}"#)
                    }
                    _ => {
                        assert_eq!(config["Cmd"], serde_json::json!(["pg_restore", "--list"]));
                        assert_eq!(config["AttachStdin"], true);
                        json(201, r#"{"Id":"restore"}"#)
                    }
                }
            }
            "POST /exec/dump/start" => {
                tokio::spawn(async move {
                    let mut io = TokioIo::new(upgrade.await.unwrap());
                    let (head, tail) = pg.dump.split_at(pg.dump.len() / 2);
                    io.write_all(&frame(1, head)).await.unwrap();
                    io.write_all(&frame(2, b"pg_dump: reading schemas\n"))
                        .await
                        .unwrap();
                    io.write_all(&frame(1, tail)).await.unwrap();
                    if pg.exit_code != 0 {
                        io.write_all(&frame(2, b"pg_dump: error: connection lost"))
                            .await
                            .unwrap();
                    }
                    io.shutdown().await.unwrap();
                });
                upgraded()
            }
            "GET /exec/dump/json" => json(
                200,
                &format!(r#"{{"Running":false,"ExitCode":{}}}"#, pg.exit_code),
            ),
            "POST /exec/restore/start" => {
                tokio::spawn(async move {
                    let mut io = TokioIo::new(upgrade.await.unwrap());
                    let mut read = Vec::new();
                    io.read_to_end(&mut read).await.unwrap();
                    let valid = read.starts_with(b"PGDMP");
                    *pg.restored.lock().unwrap() = Some(read);
                    if valid {
                        io.write_all(&frame(1, b";\n; Archive created at 2026-12-14\n"))
                            .await
                            .unwrap();
                    } else {
                        io.write_all(&frame(
                            2,
                            b"pg_restore: error: input file does not appear to be a valid archive",
                        ))
                        .await
                        .unwrap();
                    }
                    io.shutdown().await.unwrap();
                });
                upgraded()
            }
            "GET /exec/restore/json" => {
                let state = match pg.restored.lock().unwrap().as_deref() {
                    None => r#"{"Running":true,"ExitCode":null}"#,
                    Some(read) if read.starts_with(b"PGDMP") => r#"{"Running":false,"ExitCode":0}"#,
                    Some(_) => r#"{"Running":false,"ExitCode":1}"#,
                };
                json(200, state)
            }
            _ => json(404, r#"{"message":"page not found"}"#),
        }
    }
}

#[cfg(unix)]
fn hub_dumps(server: &Server) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(server.path("/var/backups/hinoko/hub"))
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[cfg(unix)]
#[tokio::test]
async fn dumps_the_hub_s_database_and_reads_it_back() {
    use std::os::unix::fs::PermissionsExt;

    let server = Server::new();
    let dump = b"PGDMP\x01\x0f\x00 a whole database".repeat(10_000);
    let (docker, pg) = postgres::docker(&dump, 0);
    let id = Uuid::new_v4();
    let reply = dump_hub(
        &server.fs,
        &docker,
        Some("hinoko"),
        id,
        "db",
        "hinoko",
        "hinoko",
    )
    .await;
    let AgentReply::Dumped { archive, size } = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert!(archive.starts_with("/var/backups/hinoko/hub/"), "{archive}");
    assert!(
        archive.ends_with(&format!("-{}.dump", id.simple())),
        "{archive}"
    );
    assert_eq!(size, dump.len() as u64);
    assert_eq!(fs::read(server.path(&archive)).unwrap(), dump);
    assert_eq!(
        pg.restored.lock().unwrap().as_deref(),
        Some(&dump[..]),
        "read back whole"
    );
    let mode = |path: &str| {
        fs::metadata(server.path(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&archive), 0o600);
    assert_eq!(mode("/var/backups/hinoko/hub"), 0o700);
    assert_eq!(hub_dumps(&server).len(), 1, "no partial file left");
}

#[cfg(unix)]
#[tokio::test]
async fn a_failed_or_unreadable_dump_leaves_no_file() {
    let server = Server::new();
    let (docker, _) = postgres::docker(b"PGDMP good", 0);
    let reply = dump_hub(
        &server.fs,
        &docker,
        Some("hinoko"),
        Uuid::new_v4(),
        "db",
        "hinoko",
        "hinoko",
    )
    .await;
    assert!(matches!(reply, AgentReply::Dumped { .. }), "{reply:?}");
    let good = hub_dumps(&server);

    let (docker, _) = postgres::docker(b"PGDMP cut short", 1);
    let reply = dump_hub(
        &server.fs,
        &docker,
        Some("hinoko"),
        Uuid::new_v4(),
        "db",
        "hinoko",
        "hinoko",
    )
    .await;
    let AgentReply::Error { message, .. } = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert!(
        message.starts_with("pg_dump failed: exit code 1"),
        "{message}"
    );
    assert!(message.contains("connection lost"), "{message}");
    assert_eq!(hub_dumps(&server), good);

    let (docker, pg) = postgres::docker(b"not a dump", 0);
    let reply = dump_hub(
        &server.fs,
        &docker,
        Some("hinoko"),
        Uuid::new_v4(),
        "db",
        "hinoko",
        "hinoko",
    )
    .await;
    let AgentReply::Error { message, .. } = reply else {
        panic!("unexpected reply: {reply:?}");
    };
    assert!(
        message.starts_with("pg_restore --list failed: exit code 1"),
        "{message}"
    );
    assert_eq!(
        pg.restored.lock().unwrap().as_deref(),
        Some(&b"not a dump"[..])
    );
    assert_eq!(hub_dumps(&server), good, "the good dump stays, alone");
}

#[cfg(unix)]
#[tokio::test]
async fn dumps_only_its_own_compose_project_s_database() {
    let server = Server::new();
    let (docker, _) = postgres::docker(b"PGDMP", 0);
    for own in [None, Some("other")] {
        let reply = dump_hub(
            &server.fs,
            &docker,
            own,
            Uuid::new_v4(),
            "db",
            "hinoko",
            "hinoko",
        )
        .await;
        assert!(
            matches!(
                reply,
                AgentReply::Error {
                    code: AgentError::NotFound,
                    ..
                }
            ),
            "{reply:?}"
        );
    }
    assert!(hub_dumps(&server).is_empty());
}
