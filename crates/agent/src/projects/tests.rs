use std::sync::atomic::{AtomicUsize, Ordering};

use hinoko_protocol::CheckoutTarget;
use tokio::sync::Semaphore;

use super::*;
use crate::deploy;

fn git_init(dir: &Path) {
    sh(dir, &["init", "--quiet"]);
}

/// Runs git in `dir` for a test, with a fixed identity.
fn sh(dir: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A fresh folder for a test.
fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("hinoko-{name}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// A fetch that never reaches a remote: it waits for `gate` to let it
/// through, as long as a slow remote would.
fn held_fetch(gate: &Arc<Semaphore>) -> Fetch {
    counted_fetch(gate, &Arc::default())
}

/// [`held_fetch`], counting in `started` the fetches started.
fn counted_fetch(gate: &Arc<Semaphore>, started: &Arc<AtomicUsize>) -> Fetch {
    let (gate, started) = (gate.clone(), started.clone());
    Arc::new(move |_, _| {
        started.fetch_add(1, Ordering::SeqCst);
        let gate = gate.clone();
        Box::pin(async move {
            gate.acquire().await.expect("gate open").forget();
            Ok(())
        })
    })
}

/// `watchlist` scanning `projects` on its own, as for a connected hub,
/// and the reports it sends.
async fn watch(
    watchlist: &Arc<Watchlist>,
    fs: &HostFs,
    projects: &[WatchedProject],
) -> (
    task::JoinHandle<()>,
    mpsc::UnboundedReceiver<Vec<ProjectReport>>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let scanner = {
        let (watchlist, fs) = (watchlist.clone(), fs.clone());
        tokio::spawn(async move {
            watchlist
                .run(&fs, |changed, _| {
                    let _ = tx.send(changed);
                })
                .await;
        })
    };
    watchlist.replace(projects.to_vec()).await;
    (scanner, rx)
}

/// Git repositories at `/srv/<name>` under `root`, watched as projects.
fn repos(root: &Path, names: &[&str]) -> Vec<WatchedProject> {
    names
        .iter()
        .map(|name| {
            let dir = root.join("srv").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            git_init(&dir);
            WatchedProject {
                id: Uuid::new_v4(),
                path: format!("/srv/{name}"),
                track: ProjectTrack::Branch,
            }
        })
        .collect()
}

/// The report of a lone scan, without what earlier scans read.
async fn scan_once(watchlist: &Watchlist, fs: &HostFs, project: &WatchedProject) -> ProjectReport {
    let mut repos = HashMap::new();
    watchlist
        .report(fs, project, &mut repos, Instant::now(), SystemTime::now())
        .await
}

#[tokio::test]
async fn reports_plain_folders_and_their_switch_to_git() {
    let root = std::env::temp_dir().join(format!("hinoko-folders-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let site: PathBuf = root.join("srv").join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("compose.yaml"), "services: {}\n").unwrap();
    let fs = HostFs::new(root.clone());
    let watchlist = Watchlist::default();
    let project = WatchedProject {
        id: Uuid::new_v4(),
        path: "/srv/site".into(),
        track: ProjectTrack::Branch,
    };
    let docker = Some(FolderInfo {
        stack: Some("Docker".into()),
    });

    let report = scan_once(&watchlist, &fs, &project).await;
    assert_eq!((report.repo, &report.folder), (None, &docker));
    let reply = inspect_folder(&fs, &site, "/srv/site").await.unwrap();
    assert!(
        matches!(&reply, AgentReply::Folder { repo: None, folder } if *folder == docker),
        "{reply:?}"
    );

    // It gains `.git`: a repository from the next scan on.
    git_init(&site);
    let report = scan_once(&watchlist, &fs, &project).await;
    assert_eq!(report.folder, None);
    assert_eq!(report.repo.unwrap().stack.as_deref(), Some("Docker"));
    let reply = inspect_folder(&fs, &site, "/srv/site").await.unwrap();
    assert!(
        matches!(
            reply,
            AgentReply::Folder {
                repo: Some(_),
                folder: None
            }
        ),
        "{reply:?}"
    );

    // It loses it: a plain folder again; then gone.
    std::fs::remove_dir_all(site.join(".git")).unwrap();
    let report = scan_once(&watchlist, &fs, &project).await;
    assert_eq!((report.repo, report.folder), (None, docker));
    std::fs::remove_dir_all(&site).unwrap();
    let report = scan_once(&watchlist, &fs, &project).await;
    assert_eq!((report.repo, report.folder), (None, None));
    let missing = inspect_folder(&fs, &site, "/srv/site").await.unwrap_err();
    assert_eq!(missing.code, AgentError::NotFound);

    let _ = std::fs::remove_dir_all(&root);
}

/// As root: adding root's repository in another user's folder, such as
/// a clone of root's in their home, says that user can change it. As
/// another user it checks nothing: CI runs it again as root.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn says_when_another_user_can_change_a_repository() {
    use std::os::unix::fs::{PermissionsExt, chown};
    if !git::is_root() {
        return;
    }
    let root = temp_root("unsafe");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let home = root.join("home");
    let app = home.join("app");
    std::fs::create_dir_all(&app).unwrap();
    // Whatever the umask: only root writes in the folders it makes.
    for dir in [&home, &app] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    git_init(&app);
    let fs = HostFs::new("/".into());
    let path = app.to_str().unwrap();
    let reply = inspect_folder(&fs, &app, path).await.unwrap();
    assert!(
        matches!(reply, AgentReply::Folder { repo: Some(_), .. }),
        "{reply:?}"
    );

    chown(&home, Some(4242), Some(4242)).unwrap();
    let refused = inspect_folder(&fs, &app, path).await.unwrap_err();
    assert_eq!(refused.code, AgentError::UnsafeRepository);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn waits_longer_while_the_remote_refuses_access() {
    assert_eq!(fetch_every(0), FETCH_EVERY);
    assert_eq!(fetch_every(1), FETCH_EVERY * 2);
    assert_eq!(fetch_every(3), FETCH_EVERY * 8);
    assert_eq!(fetch_every(6), MAX_FETCH_EVERY);
    assert_eq!(fetch_every(u32::MAX), MAX_FETCH_EVERY);

    let watchlist = Watchlist::default();
    let project = Uuid::new_v4();
    // Whether the fetch is due `minutes` after the last attempt.
    let due_after = |minutes: u64| {
        let tried = watchlist.fetches.lock().unwrap()[&project].tried.unwrap();
        watchlist.fetch_due_at(project, tried + Duration::from_secs(minutes * 60))
    };
    let refused = Failure::new(
        AgentError::Git,
        "git@github.com: Permission denied (publickey).",
    );
    assert!(watchlist.fetch_due(project), "never fetched");
    watchlist.fetched(project, Some(&refused));
    assert!(!watchlist.fetch_due(project));
    assert!(!due_after(15), "refused once: 20 minutes");
    assert!(due_after(20));
    watchlist.fetched(project, Some(&refused));
    assert!(!due_after(30), "refused twice: 40 minutes");
    assert!(due_after(40));

    // Any other outcome: every 10 minutes again.
    let unreachable = Failure::new(AgentError::Git, "Could not resolve host: x.example");
    watchlist.fetched(project, Some(&unreachable));
    assert!(due_after(10));
    watchlist.fetched(project, Some(&refused));
    watchlist.fetched(project, None);
    assert!(due_after(10));
}

#[tokio::test(start_paused = true)]
async fn waits_a_while_for_the_hub_to_list_the_projects() {
    let watchlist = Arc::new(Watchlist::default());
    // Never listed (the hub could not read them): none after the wait.
    assert_eq!(watchlist.listed(Duration::from_secs(60)).await, None);

    let project = WatchedProject {
        id: Uuid::new_v4(),
        path: "/srv/shop".into(),
        track: ProjectTrack::Branch,
    };
    let waiting = {
        let watchlist = watchlist.clone();
        tokio::spawn(async move { watchlist.listed(Duration::from_secs(60)).await })
    };
    tokio::time::sleep(Duration::from_secs(5)).await;
    watchlist.replace(vec![project.clone()]).await;
    assert_eq!(waiting.await.unwrap(), Some(vec![project]));
    // Listed, even empty: no wait.
    watchlist.replace(Vec::new()).await;
    assert_eq!(watchlist.listed(Duration::ZERO).await, Some(Vec::new()));
}

/// git processes started on this thread since the last call.
fn runs() -> usize {
    git::RUNS.with(|runs| runs.replace(0))
}

/// The scan of `projects` at `at`, on the agent's clock and the system's:
/// the reports sent, the projects told checked, and the git processes it
/// ran.
async fn scan_at(
    watchlist: &Watchlist,
    fs: &HostFs,
    projects: &[WatchedProject],
    scans: &mut Scans,
    (now, wall): (Instant, SystemTime),
) -> (Vec<ProjectReport>, Vec<Uuid>, usize) {
    runs();
    let (changed, checked) = watchlist.scan(fs, projects, scans, now, wall).await;
    (changed, checked, runs())
}

/// The time `secs` seconds into a test, on both clocks. The system's
/// runs a minute ahead: git's files are past `RACY` at every scan.
fn test_clock() -> impl Fn(u64) -> (Instant, SystemTime) {
    let (start, wall) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));
    move |secs| {
        let elapsed = Duration::from_secs(secs);
        (start + elapsed, wall + elapsed)
    }
}

#[tokio::test]
async fn runs_git_only_for_what_changed() {
    let root = temp_root("scans");
    let (origin, work) = (root.join("origin"), root.join("srv").join("app"));
    std::fs::create_dir_all(&origin).unwrap();
    std::fs::create_dir_all(root.join("srv")).unwrap();
    sh(&origin, &["init", "--quiet"]);
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "one"],
    );
    let (origin_url, work_path) = (origin.to_str().unwrap(), work.to_str().unwrap());
    sh(&root, &["clone", "--quiet", origin_url, work_path]);
    std::fs::write(work.join("app.txt"), "one\n").unwrap();
    sh(&work, &["add", "app.txt"]);
    sh(&work, &["commit", "--quiet", "-m", "two"]);

    let fs = HostFs::new(root.clone());
    let watchlist = Watchlist::with_fetch(held_fetch(&Arc::new(Semaphore::new(0))));
    let project = WatchedProject {
        id: Uuid::new_v4(),
        path: "/srv/app".into(),
        track: ProjectTrack::Branch,
    };
    let projects = [project.clone()];
    let mut scans = Scans::default();
    let at = test_clock();
    let repo = |changed: Vec<ProjectReport>| {
        assert_eq!(changed.len(), 1, "{changed:?}");
        changed[0].repo.clone().expect("a repository")
    };

    // First scan: `status`, `log` and the remote's address.
    let (changed, checked, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(0)).await;
    assert_eq!((ran, checked.len()), (3, 0));
    let first = repo(changed);
    assert_eq!(first.branch.as_deref(), Some("main"));
    assert_eq!(first.head.as_ref().unwrap().summary, "two");
    assert_eq!((first.behind, first.dirty), (Some(0), false));
    assert!(first.remote_url.is_some());

    // Nothing changed: no git, nothing sent.
    let (changed, checked, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(15)).await;
    assert_eq!((changed.len(), checked.len(), ran), (0, 0, 0));

    // A file edited in the working tree leaves `.git` as it was: seen at
    // the next `git status`, at most `RECHECK_EVERY` later.
    std::fs::write(work.join("app.txt"), "two\n").unwrap();
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(30)).await;
    assert_eq!((changed.len(), ran), (0, 0));
    let later = RECHECK_EVERY.as_secs();
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(later)).await;
    assert_eq!(ran, 1, "only git status");
    assert!(repo(changed).dirty);

    // Staged: the index changed, the report did not.
    sh(&work, &["add", "app.txt"]);
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 1)).await;
    assert_eq!((changed.len(), ran), (0, 1));

    // A commit: `status` and `log`.
    sh(&work, &["commit", "--quiet", "-m", "three"]);
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 2)).await;
    assert_eq!(ran, 2);
    let committed = repo(changed);
    assert_eq!(committed.head.unwrap().summary, "three");
    assert!(!committed.dirty);

    // Another remote: `status` and `config`.
    let elsewhere = root.join("elsewhere");
    sh(
        &work,
        &["remote", "set-url", "origin", elsewhere.to_str().unwrap()],
    );
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 3)).await;
    assert_eq!(ran, 2);
    assert_ne!(repo(changed).remote_url, first.remote_url);
    sh(&work, &["remote", "set-url", "origin", origin_url]);
    scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 4)).await;

    // A release tagged: `status` and `log`.
    sh(&work, &["tag", "v1.0.0"]);
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(later + 5)).await;
    assert_eq!(ran, 2);
    assert_eq!(repo(changed).tag.as_deref(), Some("v1.0.0"));

    // Unchanged for a while: told checked, without git.
    let told = later + CHECKED_EVERY.as_secs();
    let (changed, checked, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told)).await;
    assert_eq!((changed.len(), checked, ran), (0, vec![project.id], 0));
    let (_, checked, _) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 1)).await;
    assert!(checked.is_empty(), "not before `CHECKED_EVERY` again");

    // Fetched: read again and reported, with when.
    watchlist.fetched(project.id, None);
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 2)).await;
    assert_eq!(ran, 2);
    assert!(repo(changed).fetched_at.is_some());

    // A branch without an upstream: behind `origin/<branch>`, counted
    // with one more process (and its config changed).
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "upstream"],
    );
    sh(&work, &["fetch", "--quiet", "origin"]);
    sh(&work, &["branch", "--unset-upstream"]);
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 3)).await;
    assert_eq!(ran, 4);
    assert_eq!(repo(changed).behind, Some(1));
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(told + 4)).await;
    assert_eq!((changed.len(), ran), (0, 0));

    // Every report again each `RESEND_EVERY`, without git: one the hub
    // failed to store does not stay lost.
    let resend = later + RESEND_EVERY.as_secs();
    let (changed, checked, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(resend)).await;
    assert_eq!((changed.len(), checked.len(), ran), (1, 0, 0));
    let (changed, _, _) = scan_at(&watchlist, &fs, &projects, &mut scans, at(resend + 1)).await;
    assert!(changed.is_empty());

    // Gone: reported as missing, and forgotten.
    std::fs::remove_dir_all(&work).unwrap();
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(resend + 2)).await;
    assert_eq!((changed[0].repo.as_ref(), ran), (None, 0));
    assert!(scans.repos.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn runs_git_only_for_what_changed_behind_a_git_file() {
    let root = temp_root("gitfile");
    let srv = root.join("srv");
    let main = srv.join("main");
    std::fs::create_dir_all(&main).unwrap();
    git_init(&main);
    sh(&main, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
    // A linked worktree, and a clone whose git folder is elsewhere: their
    // `.git` is a file naming the folder that holds their state.
    let (app, site) = (srv.join("app"), srv.join("site"));
    let separate = root.join("git").join("site.git");
    std::fs::create_dir_all(root.join("git")).unwrap();
    let path = |dir: &Path| dir.to_str().unwrap().to_owned();
    sh(
        &main,
        &["worktree", "add", "--quiet", "-b", "app", &path(&app)],
    );
    sh(
        &root,
        &[
            "clone",
            "--quiet",
            "--separate-git-dir",
            &path(&separate),
            &path(&main),
            &path(&site),
        ],
    );
    // Relative, as git writes it for a submodule or with
    // `--relative-paths`: an absolute one is a path on the server, which
    // the agent's own git doesn't share in this test.
    std::fs::write(app.join(".git"), "gitdir: ../main/.git/worktrees/app\n").unwrap();
    std::fs::write(site.join(".git"), "gitdir: ../../git/site.git\n").unwrap();

    let fs = HostFs::new(root.clone());
    let watchlist = Watchlist::with_fetch(held_fetch(&Arc::new(Semaphore::new(0))));
    let repo = |changed: Vec<ProjectReport>| {
        assert_eq!(changed.len(), 1, "{changed:?}");
        changed[0].repo.clone().expect("a repository")
    };
    // The worktree's branch has no upstream: `log`, then `rev-list`.
    for (name, branch, refs) in [("app", "app", 2), ("site", "main", 1)] {
        let dir = srv.join(name);
        let projects = [WatchedProject {
            id: Uuid::new_v4(),
            path: format!("/srv/{name}"),
            track: ProjectTrack::Branch,
        }];
        let mut scans = Scans::default();
        let at = test_clock();

        // First scan: `status`, the refs and the remote's address.
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(0)).await;
        assert_eq!(ran, 1 + refs + 1, "{name}");
        assert_eq!(repo(changed).branch.as_deref(), Some(branch), "{name}");

        // Nothing changed: no git.
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(15)).await;
        assert_eq!((changed.len(), ran), (0, 0), "{name}");

        // A commit, a release tagged, a checkout: seen at the next scan.
        sh(&dir, &["commit", "--quiet", "--allow-empty", "-m", "two"]);
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(30)).await;
        assert_eq!(ran, 1 + refs, "{name}");
        assert_eq!(repo(changed).head.unwrap().summary, "two", "{name}");
        sh(&dir, &["tag", "v1.0.0"]);
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(45)).await;
        assert_eq!(ran, 1 + refs, "{name}");
        assert_eq!(repo(changed).tag.as_deref(), Some("v1.0.0"), "{name}");
        sh(&dir, &["checkout", "--quiet", "-b", "next"]);
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(60)).await;
        assert_eq!(ran, 1 + 2, "{name}: a branch without an upstream");
        assert_eq!(repo(changed).branch.as_deref(), Some("next"), "{name}");
        let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(75)).await;
        assert_eq!((changed.len(), ran), (0, 0), "{name}");
    }

    // Its git folder past the server's root: git runs at every scan.
    let fs = HostFs::new(srv.clone());
    let projects = [WatchedProject {
        id: Uuid::new_v4(),
        path: "/site".into(),
        track: ProjectTrack::Branch,
    }];
    let mut scans = Scans::default();
    let at = test_clock();
    for secs in [0, 15] {
        let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(secs)).await;
        assert_eq!(ran, 4, "`status`, `log`, `rev-list` and `config`");
    }

    let _ = std::fs::remove_dir_all(&root);
}

/// The time `path` last changed, on the system's clock.
fn modified(path: &Path) -> SystemTime {
    std::fs::metadata(path).unwrap().modified().unwrap()
}

#[tokio::test]
async fn reads_again_what_changed_just_before_a_scan() {
    let root = temp_root("racy");
    let work = root.join("srv").join("app");
    std::fs::create_dir_all(&work).unwrap();
    git_init(&work);
    sh(&work, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
    let fs = HostFs::new(root.clone());
    let watchlist = Watchlist::with_fetch(held_fetch(&Arc::new(Semaphore::new(0))));
    let projects = [WatchedProject {
        id: Uuid::new_v4(),
        path: "/srv/app".into(),
        track: ProjectTrack::Branch,
    }];
    let mut scans = Scans::default();
    let start = Instant::now();
    let at = |secs: u64, wall: SystemTime| (start + Duration::from_secs(secs), wall);
    let git = work.join(".git");

    // Scanned right as git wrote: a ref or a commit made a moment later,
    // within the same tick of the file system's clock, would leave the
    // marks as they are. The next scan reads everything again: `status`,
    // `log`, `rev-list` for a branch without an upstream, and `config`.
    let just_written = modified(&git.join("config"));
    let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(0, just_written)).await;
    assert_eq!(ran, 4);
    let settled = just_written + Duration::from_secs(60);
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(15, settled)).await;
    assert_eq!((changed.len(), ran), (0, 4));
    let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(30, settled)).await;
    assert_eq!(ran, 0, "trusted once settled");

    // Only the index changed just before: only `git status` runs again.
    std::fs::write(work.join("app.txt"), "one\n").unwrap();
    sh(&work, &["add", "app.txt"]);
    let staged = settled + Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(git.join("index"))
        .unwrap()
        .set_modified(staged)
        .unwrap();
    let (changed, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(45, staged)).await;
    assert_eq!((changed.len(), ran), (1, 1));
    let settled = staged + Duration::from_secs(60);
    let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(60, settled)).await;
    assert_eq!(ran, 1);
    let (_, _, ran) = scan_at(&watchlist, &fs, &projects, &mut scans, at(75, settled)).await;
    assert_eq!(ran, 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_version_switch_holds_its_folder_until_it_ends() {
    let root = temp_root("switch");
    let (origin, app) = (root.join("origin"), root.join("app"));
    std::fs::create_dir_all(&origin).unwrap();
    git_init(&origin);
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "one"],
    );
    sh(&origin, &["tag", "v1"]);
    sh(&root, &["clone", "--quiet", "origin", "app"]);
    // Its remote answers a fetch once the file `go` is there.
    let slow = ": > ../fetching; until [ -e ../go ]; do sleep 0.05; done; git upload-pack";
    sh(&app, &["config", "remote.origin.uploadpack", slow]);

    let fs = HostFs::new(root.clone());
    let (watchlist, deployments) = (Watchlist::default(), Deployments::default());
    let (out, _reports) = mpsc::unbounded_channel();
    let (log, _output) = mpsc::channel(deploy::OUTPUT_QUEUE);
    let switch = || {
        let request = AgentRequest::Checkout {
            path: "/app".into(),
            project: Uuid::nil(),
            target: CheckoutTarget::Tag { name: "v1".into() },
            track: ProjectTrack::Branch,
        };
        answer(&fs, &watchlist, &deployments, &out, request)
    };
    let commands = ["true".to_owned()];
    let (first, refused) = tokio::join!(switch(), async {
        tokio::time::timeout(Duration::from_secs(30), async {
            while !root.join("fetching").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the switch fetches");
        let refused = [
            switch().await,
            deploy::answer(&fs, &deployments, Uuid::nil(), "/app", &commands, &log).await,
        ];
        std::fs::write(root.join("go"), "").unwrap();
        refused
    });
    for reply in refused {
        let AgentReply::Error { code, .. } = reply else {
            panic!("not refused: {reply:?}");
        };
        assert_eq!(code, AgentError::DeployRunning);
    }
    // Free again once answered: the deployment that asked for the switch
    // runs its commands next.
    assert!(deployments.claim(&app).is_ok());
    for reply in [first, switch().await] {
        let AgentReply::Repo { repo: Some(repo) } = reply else {
            panic!("not switched: {reply:?}");
        };
        assert_eq!(repo.tag.as_deref(), Some("v1"));
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_slow_fetch_holds_back_no_report() {
    let root = temp_root("slow-fetch");
    let projects = repos(&root, &["a", "b"]);
    let fs = HostFs::new(root.clone());
    let gate = Arc::new(Semaphore::new(0));
    let watchlist = Arc::new(Watchlist::with_fetch(held_fetch(&gate)));
    let (scanner, mut rx) = watch(&watchlist, &fs, &projects).await;
    let ids = |reports: &[ProjectReport]| {
        let mut ids: Vec<Uuid> = reports.iter().map(|r| r.id).collect();
        ids.sort();
        ids
    };
    let mut all: Vec<Uuid> = projects.iter().map(|p| p.id).collect();
    all.sort();

    // Both fetches hang: both projects are reported all the same.
    let first = tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("reported while the fetches run")
        .unwrap();
    assert_eq!(ids(&first), all);
    assert!(
        first
            .iter()
            .all(|r| r.repo.as_ref().unwrap().fetched_at.is_none())
    );

    // One ends: its project is reported again at once, not at the next scan.
    gate.add_permits(1);
    let next = tokio::time::timeout(SCAN_EVERY / 2, rx.recv())
        .await
        .expect("reported once fetched")
        .unwrap();
    assert_eq!(next.len(), 1, "{next:?}");
    assert!(next[0].repo.as_ref().unwrap().fetched_at.is_some());

    scanner.abort();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn fetches_a_few_projects_at_once() {
    let root = temp_root("fetches");
    let names: Vec<String> = (0..FETCHES_AT_ONCE + 2).map(|n| n.to_string()).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let projects = repos(&root, &names);
    let fs = HostFs::new(root.clone());
    let gate = Arc::new(Semaphore::new(0));
    let started = Arc::new(AtomicUsize::new(0));
    let watchlist = Arc::new(Watchlist::with_fetch(counted_fetch(&gate, &started)));
    let (scanner, mut rx) = watch(&watchlist, &fs, &projects).await;

    // Every project is reported while `FETCHES_AT_ONCE` fetches hang.
    let first = tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("reported while the fetches run")
        .unwrap();
    assert_eq!(first.len(), projects.len());
    assert_eq!(started.load(Ordering::SeqCst), FETCHES_AT_ONCE);

    // One ends: another starts at once, still `FETCHES_AT_ONCE` in all.
    gate.add_permits(1);
    let next = tokio::time::timeout(SCAN_EVERY / 2, rx.recv())
        .await
        .expect("reported once fetched")
        .unwrap();
    assert_eq!(next.len(), 1, "{next:?}");
    assert_eq!(started.load(Ordering::SeqCst), FETCHES_AT_ONCE + 1);

    scanner.abort();
    let _ = std::fs::remove_dir_all(&root);
}
