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
    let mut pending = "é".as_bytes()[..1].to_vec();
    assert_eq!(take_complete(&mut pending, false), None);
    pending.push("é".as_bytes()[1]);
    pending.extend_from_slice(b"!");
    assert_eq!(take_complete(&mut pending, false).as_deref(), Some("é!"));
    assert!(pending.is_empty());
    assert_eq!(take_complete(&mut pending, true), None);
}

#[tokio::test]
async fn stops_sending_once_past_what_the_hub_keeps() {
    let (out, mut rx) = mpsc::channel(OUTPUT_QUEUE);
    let mut output = Output {
        deployment: Uuid::nil(),
        out: &out,
        sent: 0,
    };
    output.send("a".repeat(MAX_DEPLOYMENT_LOG)).await;
    // Exactly full: the hub cannot tell yet whether more came.
    output.send("b".into()).await;
    output.send("c".into()).await;
    drop(out);
    let mut texts = Vec::new();
    while let Some(AgentMessage::DeployLog { text, .. }) = rx.recv().await {
        texts.push(text);
    }
    assert_eq!(texts.len(), 2);
    assert_eq!(texts[1], "b");
}

#[cfg(unix)]
#[tokio::test]
async fn waits_while_the_hub_is_behind() {
    let fs = HostFs::new("/".into());
    // Room for one message: the hub reads nothing for now.
    let (out, mut rx) = mpsc::channel(1);
    let commands = ["head -c 5000000 /dev/zero | tr '\\0' a; echo; echo done".to_owned()];
    let deploy = tokio::spawn(async move {
        let dir = std::env::temp_dir();
        let dir = dir.to_str().unwrap();
        let deployments = Deployments::default();
        run(&fs, &deployments, LIMITS, Uuid::nil(), dir, &commands, &out).await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!deploy.is_finished(), "the command did not wait");

    let (mut sent, mut largest) = (0, 0);
    while let Some(AgentMessage::DeployLog { text, .. }) = rx.recv().await {
        sent += text.len();
        largest = largest.max(text.len());
    }
    assert_eq!(deploy.await.unwrap().unwrap(), None);
    // Just past the cap, then nothing; in bounded messages.
    assert!(sent > MAX_DEPLOYMENT_LOG && sent <= MAX_DEPLOYMENT_LOG + largest);
    assert!(largest < MAX_PENDING + 8192);
}

#[cfg(unix)]
#[tokio::test]
async fn runs_commands_until_one_fails() {
    let dir = std::env::temp_dir().join(format!("hinoko-deploy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fs = HostFs::new("/".into());
    let (out, mut rx) = mpsc::channel(OUTPUT_QUEUE);
    let commands = ["echo one", "pwd; echo two >&2", "exit 3", "echo never"].map(String::from);
    let path = dir.to_str().unwrap();
    let deployments = Deployments::default();
    let failed = run(
        &fs,
        &deployments,
        LIMITS,
        Uuid::nil(),
        path,
        &commands,
        &out,
    )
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

#[test]
fn a_folder_is_free_again_even_after_a_panic() {
    let dir = std::env::temp_dir();
    let deployments = Deployments::default();
    let refused = |dir: &Path| {
        let claim = deployments.claim(dir);
        claim.is_err_and(|failure| failure.code == AgentError::DeployRunning)
    };
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _claim = deployments.claim(&dir);
        assert!(refused(&dir));
        // Another spelling, and another folder.
        assert!(refused(&dir.join(".")));
        assert!(!refused(&dir.join("other")));
        panic!("expected by the test");
    }));
    let message = panicked.unwrap_err();
    assert_eq!(message.downcast_ref(), Some(&"expected by the test"));
    assert!(!refused(&dir));
}

#[test]
fn a_restore_takes_what_is_inside_its_folder_too() {
    let deployments = Deployments::default();
    let [srv, app, api, other] = ["/srv", "/srv/app", "/srv/app/api", "/srv/app2"]
        .map(|path| std::env::temp_dir().join(&path[1..]));
    {
        let _restore = deployments.claim_whole(&app).unwrap();
        for dir in [&srv, &app, &api] {
            assert!(deployments.claim(dir).is_err(), "{}", dir.display());
            assert!(deployments.claim_whole(dir).is_err(), "{}", dir.display());
        }
        assert!(deployments.claim(&other).is_ok());
        assert!(deployments.claim_whole(&other).is_ok());
    }
    for running in [&srv, &app, &api] {
        let _deployment = deployments.claim(running).unwrap();
        assert!(deployments.claim_whole(&app).is_err());
    }
    // Two deployments, one in a folder of the other's, still run together.
    let _outer = deployments.claim(&app).unwrap();
    assert!(deployments.claim(&api).is_ok());
}

#[test]
fn a_backup_and_a_restore_never_share_a_folder() {
    let deployments = Deployments::default();
    let [srv, app, api, other] = ["/srv", "/srv/app", "/srv/app/api", "/srv/app2"]
        .map(|path| std::env::temp_dir().join(&path[1..]));
    let code = |claim: Result<Claim, Failure>| claim.err().map(|failure| failure.code);
    for read in [&srv, &app, &api] {
        let backup = deployments.claim_read(read).unwrap();
        let refused = code(deployments.claim_whole(&app));
        assert_eq!(refused, Some(AgentError::BackupRunning));
        // Only a restore is: not a deployment, nor another backup, whose end
        // leaves the first one's hold.
        for dir in [&srv, &app, &api] {
            assert_eq!(code(deployments.claim(dir)), None);
            assert_eq!(code(deployments.claim_read(dir)), None);
        }
        let refused = code(deployments.claim_whole(&app));
        assert_eq!(refused, Some(AgentError::BackupRunning));
        drop(backup);
        let _restore = deployments.claim_whole(&app).unwrap();
        let refused = code(deployments.claim_read(read));
        assert_eq!(refused, Some(AgentError::DeployRunning));
    }
    let _backup = deployments.claim_read(&other).unwrap();
    assert_eq!(code(deployments.claim_whole(&app)), None);
}

#[test]
fn a_backup_and_a_restore_never_share_a_volume() {
    let deployments = Deployments::default();
    let [a, b, data, db] = ["a/app", "b/app", "docker", "docker/app_db/_data"]
        .map(|path| std::env::temp_dir().join(path));
    let code = |added: Result<(), Failure>| added.err().map(|failure| failure.code);
    let backup = deployments.claim_read(&a).unwrap();
    backup.add_volumes(["app_cache", "app_db"]).unwrap();
    backup.add_folders([db.as_path()]).unwrap();
    {
        // A restore of another folder, by the volume's name, then by its folder.
        let restore = deployments.claim_whole(&b).unwrap();
        let refused = code(restore.add_volumes(["app_new", "app_db"]));
        assert_eq!(refused, Some(AgentError::BackupRunning));
        let refused = code(restore.add_folders([db.as_path()]));
        assert_eq!(refused, Some(AgentError::BackupRunning));
        // Nothing was taken of what was refused.
        assert_eq!(code(backup.add_volumes(["app_new"])), None);
    }
    let refused = deployments.claim_whole(&data).err().unwrap();
    assert_eq!(refused.code, AgentError::BackupRunning);
    drop(backup);

    // The other way round, from a project around its own volume.
    let restore = deployments.claim_whole(&data).unwrap();
    restore.add_volumes(["app_db"]).unwrap();
    restore.add_folders([db.as_path()]).unwrap();
    let backup = deployments.claim_read(&a).unwrap();
    let refused = code(backup.add_volumes(["app_db"]));
    assert_eq!(refused, Some(AgentError::DeployRunning));
    drop(restore);
    assert_eq!(code(backup.add_volumes(["app_db"])), None);
}

#[cfg(unix)]
#[test]
fn a_folder_that_is_gone_is_known_through_the_links_above_it() {
    let root = std::env::temp_dir().join(format!("hinoko-claim-{}", Uuid::new_v4()));
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::os::unix::fs::symlink("data", root.join("link")).unwrap();
    let deployments = Deployments::default();
    let backup = deployments.claim_read(&root.join("data")).unwrap();
    let refused = deployments.claim_whole(&root.join("link/app")).err();
    assert_eq!(refused.unwrap().code, AgentError::BackupRunning);
    drop(backup);
    let _restore = deployments.claim_whole(&root.join("link/app")).unwrap();
    assert!(deployments.claim_read(&root.join("data")).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn backups_are_let_in_again_whatever_ends_a_restore() {
    let dir = std::env::temp_dir();
    let deployments = std::sync::Arc::new(Deployments::default());
    for panics in [false, true] {
        let (started, holds) = tokio::sync::oneshot::channel();
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let restore = tokio::spawn({
            let (deployments, dir) = (deployments.clone(), dir.clone());
            async move {
                let _claim = deployments.claim_whole(&dir).unwrap();
                started.send(()).unwrap();
                let _ = ended.await;
                panic!("expected by the test");
            }
        });
        holds.await.unwrap();
        let refused = deployments.claim_read(&dir).err().unwrap();
        assert_eq!(refused.code, AgentError::DeployRunning);
        if panics {
            end.send(()).unwrap();
        } else {
            restore.abort();
        }
        assert_eq!(restore.await.unwrap_err().is_panic(), panics);
        assert!(deployments.claim_read(&dir).is_ok());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn one_deployment_runs_in_a_folder_whatever_ends_it() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!("hinoko-claim-{}", Uuid::new_v4()));
    for name in ["one", "two"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }
    symlink("one", root.join("current")).unwrap();
    let deployments = std::sync::Arc::new(Deployments::default());
    // The connection that asked is gone: nothing reads the output.
    let deploy = |name: &str, limits: Limits, command: &str| {
        let deployments = deployments.clone();
        let (dir, commands) = (root.join(name), [command.to_owned()]);
        async move {
            let (out, _) = mpsc::channel(OUTPUT_QUEUE);
            let fs = HostFs::new("/".into());
            let dir = dir.to_str().unwrap();
            run(&fs, &deployments, limits, Uuid::nil(), dir, &commands, &out)
                .await
                .map(|failed| failed.map(|failure| failure.exit_code))
                .map_err(|failure| failure.code)
        }
    };
    let started = async || {
        while deployments.claim(&root.join("current")).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    // The first one switches the link it was asked through.
    let switch = "ln -sfn two ../current; until [ -e go ]; do sleep 0.05; done";
    let first = tokio::spawn(deploy("current", LIMITS, switch));
    started().await;
    while std::fs::read_link(root.join("current")).unwrap() != Path::new("two") {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for name in ["current", "one"] {
        let second = deploy(name, LIMITS, "true").await;
        assert_eq!(second, Err(AgentError::DeployRunning), "{name}");
    }
    assert_eq!(deploy("two", LIMITS, "true").await, Ok(None));
    std::fs::write(root.join("one/go"), "").unwrap();
    assert_eq!(first.await.unwrap(), Ok(None));

    // Free again, after a failure, a command stopped, and a dropped one.
    let failed = deploy("current", LIMITS, "exit 3").await;
    assert_eq!(failed, Ok(Some(Some(3))));
    let short = Limits {
        command: Duration::from_millis(100),
        grace: Duration::from_millis(50),
        ..LIMITS
    };
    let stopped = deploy("current", short, "sleep 20").await;
    assert_eq!(stopped, Ok(Some(None)));
    let dropped = tokio::spawn(deploy("current", LIMITS, "sleep 20"));
    started().await;
    dropped.abort();
    assert!(dropped.await.unwrap_err().is_cancelled());
    assert_eq!(deploy("current", LIMITS, "true").await, Ok(None));
    let _ = std::fs::remove_dir_all(&root);
}

/// What commands start, and what ends with them.
#[cfg(target_os = "linux")]
mod sessions {
    use std::path::PathBuf;

    use super::*;

    /// Writes to its output and to the file `beats` for some 20 seconds,
    /// or until its output is closed.
    const BEAT: &str =
        "for i in $(seq 400); do sleep 0.05; echo beat; echo >> beats; done 2>/dev/null";

    /// Beats in the background after `setup`, twice: in the command's folder
    /// `plain`, and in `timed` under `timeout`, which moves what it runs to
    /// a process group of its own.
    fn beat_twice(setup: &str) -> String {
        format!(
            "mkdir plain timed; (cd plain; {setup} {BEAT}) & \
                 (cd timed; exec timeout 20 sh -c '{setup} {BEAT}') &"
        )
    }

    /// Where commands run: here and, as root, in a `chroot` too, as on a
    /// server. CI runs these tests again as root, through `sudo`.
    fn roots() -> impl Iterator<Item = Option<&'static Path>> {
        let chroot = crate::git::is_root().then_some(Some(Path::new("/")));
        std::iter::once(None).chain(chroot)
    }

    fn folder() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hinoko-group-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The exit code and the output of `command`, run in `dir`.
    async fn run_command(
        chroot: Option<&Path>,
        limits: Limits,
        dir: &Path,
        command: &str,
    ) -> (Option<i32>, String) {
        let (out, rx) = mpsc::channel(OUTPUT_QUEUE);
        let mut output = Output {
            deployment: Uuid::nil(),
            out: &out,
            sent: 0,
        };
        let log = tokio::spawn(read(rx, Duration::ZERO));
        let code = run_one(chroot, limits, dir.to_str().unwrap(), command, &mut output)
            .await
            .unwrap();
        drop(out);
        (code, log.await.unwrap())
    }

    /// The whole output, by a hub that takes `every` to read a message.
    async fn read(mut rx: mpsc::Receiver<AgentMessage>, every: Duration) -> String {
        let mut log = String::new();
        loop {
            tokio::time::sleep(every).await;
            match rx.recv().await {
                Some(AgentMessage::DeployLog { text, .. }) => log.push_str(&text),
                _ => return log,
            }
        }
    }

    fn beats(dir: &Path) -> u64 {
        std::fs::metadata(dir.join("beats")).map_or(0, |meta| meta.len())
    }

    /// Waits until `beats` grows.
    async fn wait_for_a_beat(dir: &Path) {
        let before = beats(dir);
        for _ in 0..200 {
            if beats(dir) > before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("nothing runs");
    }

    /// Checks that `beats` no longer grows.
    async fn assert_nothing_runs(dir: &Path) {
        // A write under way when its process was killed.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = beats(dir);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(beats(dir), before, "something still runs");
    }

    #[tokio::test]
    async fn a_command_ends_with_its_shell_and_spares_the_background() {
        let limits = Limits {
            drain: Duration::from_millis(200),
            ..LIMITS
        };
        for chroot in roots() {
            let dir = folder();
            let command = format!("({BEAT}) & echo started");
            let (code, log) = run_command(chroot, limits, &dir, &command).await;
            assert_eq!(code, Some(0));
            assert!(log.contains("started\n"), "{log}");
            // Its output is still read: writing to it does not end it. The
            // first beat may be one already under way.
            wait_for_a_beat(&dir).await;
            wait_for_a_beat(&dir).await;
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_command_past_its_limit_ends_with_all_it_started() {
        let limits = Limits {
            command: Duration::from_secs(2),
            grace: Duration::from_millis(300),
            ..LIMITS
        };
        // The shell ends when asked to, what it started does not.
        let started = beat_twice("trap \"\" TERM;");
        let command = format!("{started} trap 'echo asked; exit 0' TERM; wait");
        for chroot in roots() {
            let dir = folder();
            let (code, log) = run_command(chroot, limits, &dir, &command).await;
            assert_eq!(code, None);
            assert!(log.contains("asked\n"), "{log}");
            assert!(log.ends_with("\n[stopped after 0 min]\n"), "{log}");
            for name in ["plain", "timed"] {
                assert!(beats(&dir.join(name)) > 0, "{name}");
                assert_nothing_runs(&dir.join(name)).await;
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_dropped_command_ends_with_all_it_started() {
        let dir = folder();
        let folder = dir.clone();
        let command = tokio::spawn(async move {
            let command = format!("{} wait", beat_twice(""));
            run_command(None, LIMITS, &folder, &command).await
        });
        let folders = ["plain", "timed"].map(|name| dir.join(name));
        for folder in &folders {
            wait_for_a_beat(folder).await;
        }
        command.abort();
        assert!(command.await.unwrap_err().is_cancelled());
        for folder in &folders {
            assert_nothing_runs(folder).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_hub_that_reads_slowly_gets_the_end_of_the_output() {
        let limits = Limits {
            drain: Duration::from_millis(300),
            ..LIMITS
        };
        let (out, rx) = mpsc::channel(1);
        let log = tokio::spawn(read(rx, Duration::from_millis(350)));
        let mut output = Output {
            deployment: Uuid::nil(),
            out: &out,
            sent: 0,
        };
        let command = "head -c 200000 /dev/zero | tr '\\0' a; echo end";
        let code = run_one(None, limits, "/", command, &mut output).await;
        assert_eq!(code.unwrap(), Some(0));
        drop(out);
        let log = log.await.unwrap();
        assert_eq!(log.len(), 200_004);
        assert!(log.ends_with("aend\n"));
    }
}
