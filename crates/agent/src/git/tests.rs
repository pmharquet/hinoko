use super::*;

/// Runs git in `dir` for a test, with a fixed identity.
fn sh(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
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
        status.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

#[tokio::test]
async fn follows_branches_and_releases() {
    let root = std::env::temp_dir().join(format!("hinoko-git-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (origin, work) = (root.join("origin"), root.join("work"));
    let fs = HostFs::new("/".into());
    std::fs::create_dir_all(&origin).unwrap();
    sh(&origin, &["init", "--quiet"]);
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "one"],
    );
    sh(&origin, &["tag", "v0.9.0"]);
    sh(&origin, &["branch", "dev"]);
    sh(
        &root,
        &[
            "clone",
            "--quiet",
            origin.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );

    // New commits and releases upstream: behind once fetched.
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "two"],
    );
    sh(&origin, &["tag", "v0.10.0"]);
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "three"],
    );
    sh(&origin, &["tag", "v0.11.0-rc.1"]);
    let release = ProjectTrack::Release {
        pattern: "v*".into(),
        stable_only: true,
    };
    // The owner's `FETCH_HEAD` stays as it was.
    let fetch_head = work.join(".git").join("FETCH_HEAD");
    std::fs::write(&fetch_head, "kept\n").unwrap();
    fetch(&fs, &work).await.unwrap();
    assert_eq!(std::fs::read_to_string(&fetch_head).unwrap(), "kept\n");
    RUNS.with(|runs| runs.set(0));
    let repo = inspect(&fs, &work, &release).await.unwrap();
    // `status`, `log` with every tag, and the remote's address.
    assert_eq!(RUNS.with(std::cell::Cell::get), 3);
    assert_eq!(repo.branch.as_deref(), Some("main"));
    assert_eq!(repo.behind, Some(2));
    assert_eq!(repo.latest.as_deref(), Some("v0.10.0"));

    let refs = remote_refs(&fs, &work).await.unwrap();
    assert_eq!(refs.branches, ["dev", "main"]);
    assert_eq!(refs.tags, ["v0.11.0-rc.1", "v0.10.0", "v0.9.0"]);
    assert_eq!(refs.remote_error, None);

    // A release, then back to a branch, moved forward to its remote.
    checkout(
        &fs,
        &work,
        &CheckoutTarget::Tag {
            name: "v0.10.0".into(),
        },
    )
    .await
    .unwrap();
    let repo = inspect(&fs, &work, &release).await.unwrap();
    assert_eq!((repo.branch, repo.tag.as_deref()), (None, Some("v0.10.0")));
    assert_eq!(repo.latest, None, "already on the latest release");
    let older = ProjectTrack::Release {
        pattern: "v0.9.*".into(),
        stable_only: true,
    };
    let repo = inspect(&fs, &work, &older).await.unwrap();
    assert_eq!(repo.latest, None, "never an older release");
    checkout(
        &fs,
        &work,
        &CheckoutTarget::Branch {
            name: "main".into(),
        },
    )
    .await
    .unwrap();
    let repo = inspect(&fs, &work, &ProjectTrack::Branch).await.unwrap();
    assert_eq!(
        (repo.branch.as_deref(), repo.behind),
        (Some("main"), Some(0))
    );
    checkout(&fs, &work, &CheckoutTarget::Branch { name: "dev".into() })
        .await
        .unwrap();

    // Never over local changes, never an unknown ref.
    let unknown = checkout(&fs, &work, &CheckoutTarget::Tag { name: "v9".into() }).await;
    assert_eq!(unknown.unwrap_err().code, AgentError::UnknownRef);
    std::fs::write(work.join("tracked"), "x").unwrap();
    sh(&work, &["add", "tracked"]);
    let dirty = checkout(
        &fs,
        &work,
        &CheckoutTarget::Branch {
            name: "main".into(),
        },
    )
    .await;
    assert_eq!(dirty.unwrap_err().code, AgentError::Dirty);

    // A remote that cannot be read: what the repository knows, with why.
    sh(&work, &["branch", "local-only"]);
    let gone = root.join("gone");
    sh(
        &work,
        &["remote", "set-url", "origin", gone.to_str().unwrap()],
    );
    let refs = remote_refs(&fs, &work).await.unwrap();
    assert_eq!(refs.branches, ["dev", "local-only", "main"]);
    assert_eq!(refs.tags, ["v0.11.0-rc.1", "v0.10.0", "v0.9.0"]);
    assert!(refs.remote_error.is_some());
    assert!(fetch(&fs, &work).await.is_err());
    assert_eq!(std::fs::read_to_string(&fetch_head).unwrap(), "kept\n");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn reads_tags_whatever_the_owner_s_log_config() {
    let work = std::env::temp_dir().join(format!("hinoko-tags-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work).unwrap();
    let fs = HostFs::new("/".into());
    sh(&work, &["init", "--quiet"]);
    sh(&work, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
    sh(&work, &["tag", "v1.0.0"]);
    sh(&work, &["commit", "--quiet", "--allow-empty", "-m", "two"]);
    sh(&work, &["tag", "v1.1.0"]);
    sh(&work, &["branch", "other"]);
    sh(&work, &["checkout", "--quiet", "--detach", "v1.0.0"]);
    // Full ref names in the decorations, as with this line in the
    // repository's or the owner's git config.
    sh(&work, &["config", "log.decorate", "full"]);
    let release = ProjectTrack::Release {
        pattern: "v*".into(),
        stable_only: true,
    };
    let read = |work: PathBuf| {
        let (fs, release) = (fs.clone(), release.clone());
        async move { inspect(&fs, &work, &release).await.unwrap() }
    };
    let repo = read(work.clone()).await;
    assert_eq!(repo.tag.as_deref(), Some("v1.0.0"));
    assert_eq!(repo.latest.as_deref(), Some("v1.1.0"));

    // git 2.15 has no `--decorate-refs`: branches decorate the commits
    // too, and the same tags come out.
    let tags = |only_tags: bool| {
        let repo = Repo::open(&fs, &work).unwrap();
        async move {
            let out = run(repo.log(true, only_tags), COMMAND_TIMEOUT)
                .await
                .unwrap();
            let mut tags: Vec<(String, Vec<String>)> = out
                .lines()
                .filter_map(parse_decorated)
                .map(|(commit, names)| (commit.sha, names.into_iter().map(str::to_owned).collect()))
                .collect();
            tags.sort();
            tags
        }
    };
    let (only, all) = (tags(true).await, tags(false).await);
    assert_eq!(only, all);
    assert_eq!(only.len(), 2, "{only:?}");
    // What git says when it does not know an option of `log`.
    let mut old = Repo::open(&fs, &work).unwrap().git.command(Some(&work));
    old.args(["log", "--decorate-refs-of-a-later-git"]);
    let done = output(old, COMMAND_TIMEOUT).await.unwrap();
    assert!(lacks_decorate_refs(&done.stderr));
    assert!(lacks_decorate_refs(
        b"fatal: unrecognized argument: --decorate-refs=refs/tags\n"
    ));
    assert!(!lacks_decorate_refs(b"fatal: bad object HEAD\n"));

    // Tags left out of `git log` by the owner still count.
    sh(&work, &["config", "log.excludeDecoration", "refs/tags/"]);
    let repo = read(work.clone()).await;
    assert_eq!(repo.tag.as_deref(), Some("v1.0.0"));

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn runs_no_hook_of_the_repository() {
    let root = std::env::temp_dir().join(format!("hinoko-hooks-{}", uuid::Uuid::new_v4()));
    let (origin, work) = (root.join("origin"), root.join("work"));
    let (ran, shared) = (root.join("ran"), root.join("shared-hooks"));
    let fs = HostFs::new("/".into());
    std::fs::create_dir_all(&origin).unwrap();
    sh(&origin, &["init", "--quiet"]);
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "one"],
    );
    sh(&origin, &["tag", "v1.0.0"]);
    sh(
        &root,
        &[
            "clone",
            "--quiet",
            origin.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "two"],
    );
    sh(&origin, &["tag", "v1.1.0"]);
    // Hooks that a fetch, a switch or a merge would run, in `.git/hooks`
    // and in a folder the repository's config names.
    let marker = ran.to_string_lossy().replace('\\', "/");
    let hook = format!("#!/bin/sh\necho \"$0\" >> '{marker}'\n");
    for folder in [work.join(".git").join("hooks"), shared.clone()] {
        std::fs::create_dir_all(&folder).unwrap();
        for name in [
            "reference-transaction",
            "post-checkout",
            "post-merge",
            "pre-auto-gc",
        ] {
            let path = folder.join(name);
            std::fs::write(&path, &hook).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }
    // git run by hand runs them, the agent's does not.
    let runs_hooks = |work: &Path| {
        sh(work, &["checkout", "--quiet", "--detach", "v1.0.0"]);
        assert!(ran.exists(), "the hooks are live");
        std::fs::remove_file(&ran).unwrap();
    };
    runs_hooks(&work);
    fetch(&fs, &work).await.unwrap();
    let tag = CheckoutTarget::Tag {
        name: "v1.1.0".into(),
    };
    checkout(&fs, &work, &tag).await.unwrap();
    assert!(!ran.exists(), "ran {:?}", std::fs::read_to_string(&ran));

    sh(
        &work,
        &["config", "core.hooksPath", &shared.to_string_lossy()],
    );
    runs_hooks(&work);
    // A switch, then a merge that moves `main` forward.
    let main = CheckoutTarget::Branch {
        name: "main".into(),
    };
    checkout(&fs, &work, &main).await.unwrap();
    assert!(!ran.exists(), "ran {:?}", std::fs::read_to_string(&ran));
    let repo = inspect(&fs, &work, &ProjectTrack::Branch).await.unwrap();
    assert_eq!(
        (repo.branch.as_deref(), repo.behind),
        (Some("main"), Some(0))
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tells_why_a_fetch_failed() {
    let reason = |m: &str| fetch_error(&Failure::new(AgentError::Git, m)).reason;
    assert_eq!(
        reason("error: cannot open '.git/FETCH_HEAD': Read-only file system"),
        FetchFailure::ReadOnly
    );
    // A file that belongs to another user, such as root after an agent
    // of 0.3.0 or older fetched: git's message names it.
    assert_eq!(
        reason("error: cannot open '.git/FETCH_HEAD': Permission denied"),
        FetchFailure::Other
    );
    assert_eq!(
        reason(
            "error: cannot update the ref 'refs/remotes/origin/main': unable to append to \
                 '.git/logs/refs/remotes/origin/main': Permission denied"
        ),
        FetchFailure::Other
    );
    assert_eq!(
        reason(
            "git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository."
        ),
        FetchFailure::Auth
    );
    assert_eq!(
        reason(
            "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
        ),
        FetchFailure::Auth
    );
    assert_eq!(
        reason("fatal: unable to access 'https://x.example/': Could not resolve host: x.example"),
        FetchFailure::Unreachable
    );
    assert_eq!(reason("git took too long"), FetchFailure::Timeout);
    assert_eq!(reason("fatal: something else"), FetchFailure::Other);
}

#[test]
fn keeps_the_reason_ssh_gave() {
    // What git prints when GitHub refuses the SSH key.
    let refused = "git@github.com: Permission denied (publickey).\n\
                       fatal: Could not read from remote repository.\n\
                       \n\
                       Please make sure you have the correct access rights\n\
                       and the repository exists.\n";
    let message = error_message(refused);
    assert_eq!(
        message,
        "git@github.com: Permission denied (publickey).\n\
             fatal: Could not read from remote repository."
    );
    let failure = Failure::new(AgentError::Git, message);
    assert_eq!(fetch_error(&failure).reason, FetchFailure::Auth);

    let noisy = "warning: one\nwarning: two\nerror: three\nfatal: four\n";
    assert_eq!(
        error_message(noisy),
        "warning: two\nerror: three\nfatal: four"
    );
}

#[test]
fn collects_branches_and_tags() {
    let names = [
        "refs/heads/main",
        "refs/tags/v0.9.0",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
        "refs/remotes/origin/dev",
        "refs/remotes/upstream/other",
        "refs/tags/v0.10.0",
    ];
    let refs = collect_refs(names.into_iter());
    assert_eq!(refs.branches, ["dev", "main"]);
    assert_eq!(refs.tags, ["v0.10.0", "v0.9.0"]);
    assert_eq!(refs.remote_error, None);
}

fn ubuntu() -> User {
    User {
        uid: 1000,
        gid: 1001,
        name: Some("ubuntu".into()),
        home: Some("/home/ubuntu".into()),
    }
}

fn args(cmd: &Command) -> Vec<String> {
    cmd.as_std()
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn env<'a>(cmd: &'a Command, name: &str) -> Option<&'a str> {
    cmd.as_std()
        .get_envs()
        .find(|(n, _)| *n == name)
        .and_then(|(_, v)| v?.to_str())
}

#[test]
fn runs_git_on_the_server_as_the_owner() {
    let git = Runner {
        chroot: Some("/host".into()),
        user: Some(ubuntu()),
        pinned: None,
    };
    let cmd = git.command(Some(&Path::new("/host").join("srv").join("app")));
    assert_eq!(cmd.as_std().get_program(), "chroot");
    assert_eq!(
        args(&cmd)[..5],
        ["--userspec=1000:1001", "/host", "git", "-C", "/srv/app"]
    );
    assert_eq!(env(&cmd, "HOME"), Some("/home/ubuntu"));
    assert_eq!(env(&cmd, "USER"), Some("ubuntu"));
    assert_eq!(env(&cmd, "PATH"), Some(deploy::PATH));
    assert_eq!(git.path(Path::new("/host")), PathBuf::from("/"));

    // Without the server's git: the agent's own, on its own paths.
    let git = Runner {
        chroot: None,
        user: Some(User {
            name: None,
            home: None,
            ..ubuntu()
        }),
        pinned: None,
    };
    let cmd = git.command(Some(Path::new("/host/srv/app")));
    assert_eq!(cmd.as_std().get_program(), "git");
    assert_eq!(args(&cmd)[..2], ["-C", "/host/srv/app"]);
    assert_eq!(env(&cmd, "HOME"), Some("/"), "never the agent's home");
    assert_eq!(env(&cmd, "USER"), None);
}

#[test]
fn keeps_git_s_ownership_check_as_root() {
    let safe = |git: &Runner, value: &str| {
        args(&git.command(Some(Path::new("/srv/app"))))
            .windows(2)
            .any(|pair| pair == ["-c", value])
    };
    let safe_anywhere = |git: &Runner| safe(git, "safe.directory=*");
    // As another user: repositories of someone else's are read too.
    let user = Runner {
        chroot: None,
        user: Some(ubuntu()),
        pinned: None,
    };
    assert!(safe_anywhere(&user));
    let agent = Runner {
        chroot: None,
        user: None,
        pinned: None,
    };
    assert!(safe_anywhere(&agent), "an agent that is not root");

    // As root: git refuses a repository, or a folder around it, of
    // another user's, should one take the place of root's.
    let root = User {
        uid: 0,
        gid: 0,
        name: Some("root".into()),
        home: Some("/root".into()),
    };
    let in_chroot = Runner {
        chroot: Some("/host".into()),
        user: Some(root.clone()),
        pinned: None,
    };
    assert!(!safe_anywhere(&in_chroot));
    // Nor do the folders root's own git config trusts, `*` among them.
    assert!(safe(&in_chroot, "safe.directory="));
    let git = Runner {
        chroot: None,
        user: Some(root),
        pinned: None,
    };
    assert!(!safe_anywhere(&git));
    assert!(safe(&git, "safe.directory="));
    assert!(!safe(&user, "safe.directory="));
    // As anyone, no hook runs.
    for runner in [&user, &agent, &in_chroot, &git] {
        assert!(safe(runner, "core.hooksPath=/dev/null"));
    }
    // Nor does a sudo user's count as root's.
    let cmd = git.command(Some(Path::new("/srv/app")));
    assert!(
        cmd.as_std()
            .get_envs()
            .any(|(name, value)| name == "SUDO_UID" && value.is_none())
    );
}

/// Whether the agent runs no git in `dir` because another user can
/// change the repository.
#[cfg(target_os = "linux")]
fn refuses_git(fs: &HostFs, dir: &Path) -> bool {
    Runner::in_repo(fs, dir).is_err_and(|failure| failure.code == AgentError::UnsafeRepository)
}

/// A file of `uid`'s, with this mode and type.
fn stat(uid: u32, gid: u32, mode: u32) -> Stat {
    Stat { uid, gid, mode }
}

#[test]
fn runs_git_only_as_an_owner_no_one_else_can_swap() {
    let never = |_: u32| -> bool { unreachable!("no group to look up") };
    let root_only = |stat: Stat| only_theirs(stat, 0, true, never);
    // A folder only root can rename root's entries in.
    assert!(root_only(stat(0, 0, 0o40755)));
    assert!(root_only(stat(0, 0, 0o40700)));
    // Others write in it, but the sticky bit keeps root's entries: `/tmp`.
    assert!(root_only(stat(0, 0, 0o41777)));
    assert!(root_only(stat(0, 0, 0o43775)));
    // Another user's folder, or one its group or others can write in.
    assert!(!root_only(stat(1000, 0, 0o40755)));
    assert!(!root_only(stat(1000, 0, 0o41777)));
    let no_group = |_: u32| false;
    assert!(!only_theirs(stat(0, 0, 0o40775), 0, true, no_group));
    assert!(!only_theirs(stat(0, 0, 0o42775), 0, true, no_group));
    assert!(!root_only(stat(0, 0, 0o40757)));
    assert!(!root_only(stat(0, 0, 0o40777)));
    // A link where a folder should be leads to one nothing checked.
    assert!(!root_only(stat(0, 0, 0o120777)));

    // Another user's: theirs or root's, and no one else writes it.
    let ubuntu = |stat: Stat, folder: bool, own: bool| {
        only_theirs(stat, 1000, folder, |gid| {
            assert_eq!(gid, 1000);
            own
        })
    };
    assert!(ubuntu(stat(1000, 1000, 0o40755), true, false));
    assert!(ubuntu(stat(0, 0, 0o40755), true, false));
    assert!(
        !ubuntu(stat(1001, 1000, 0o40755), true, true),
        "another user's"
    );
    // A group they alone belong to, such as their own group: theirs.
    assert!(ubuntu(stat(1000, 1000, 0o42775), true, true));
    assert!(ubuntu(stat(1000, 1000, 0o100664), false, true));
    assert!(!ubuntu(stat(1000, 1000, 0o42775), true, false));
    assert!(!ubuntu(stat(1000, 1000, 0o100664), false, false));
    assert!(!ubuntu(stat(1000, 1000, 0o100646), false, true));
    // The sticky bit counts for a folder git works in, never for the
    // `.git`: others could add their own files there.
    assert!(ubuntu(stat(1000, 1000, 0o41777), true, false));
    assert!(!ubuntu(stat(1000, 1000, 0o41777), false, false));
    // A link is only its owner's.
    assert!(ubuntu(stat(1000, 1000, 0o120777), false, false));
    assert!(!ubuntu(stat(1001, 1001, 0o120777), false, false));

    // The `.git`'s owner, when no one else can change the repository.
    let git = stat(1000, 1000, 0o40755);
    let config = stat(1000, 1000, 0o100644);
    let folders = |ok: bool| move |theirs: &dyn Fn(Stat) -> bool| ok && theirs(git);
    let not_own = |_: u32, _: u32| false;
    // A `.git` folder with no `commondir` leads nowhere else.
    let nowhere = |kind: u32, _: &dyn Fn(Stat, bool) -> bool| -> bool {
        assert_eq!(kind, FOLDER);
        true
    };
    assert_eq!(
        git_user(
            Some(git),
            || Some(Some(config)),
            nowhere,
            folders(true),
            not_own
        ),
        Some((1000, 1000))
    );
    assert_eq!(
        git_user(Some(git), || Some(None), nowhere, folders(true), not_own),
        Some((1000, 1000)),
        "no config"
    );
    // Not when another user could change the folders, the `.git` or
    // its config, nor when one of them can't be read.
    assert_eq!(
        git_user(
            Some(git),
            || Some(Some(config)),
            nowhere,
            folders(false),
            not_own
        ),
        None
    );
    let shared = stat(1000, 1000, 0o42775);
    let group = |own: bool| move |gid: u32, uid: u32| (gid, uid) == (1000, 1000) && own;
    assert_eq!(
        git_user(
            Some(shared),
            || Some(None),
            nowhere,
            folders(true),
            group(false)
        ),
        None
    );
    assert_eq!(
        git_user(
            Some(shared),
            || Some(None),
            nowhere,
            folders(true),
            group(true)
        ),
        Some((1000, 1000))
    );
    let writable = stat(1000, 1000, 0o100666);
    assert_eq!(
        git_user(
            Some(git),
            || Some(Some(writable)),
            nowhere,
            folders(true),
            not_own
        ),
        None
    );
    assert_eq!(
        git_user(Some(git), || None, nowhere, folders(true), not_own),
        None
    );
    assert_eq!(
        git_user(None, || Some(None), nowhere, folders(true), not_own),
        None
    );
    // Nor when its `commondir` leads to a git folder that fails.
    assert_eq!(
        git_user(
            Some(git),
            || Some(Some(config)),
            |_, _| false,
            folders(true),
            not_own
        ),
        None
    );
    // A `.git` file or link has no config of its own to read: the git
    // folder it leads to decides, with the same check.
    let unread = || -> Option<Option<Stat>> { unreachable!("no config in a link") };
    let leads = |ok: bool, to: Stat, expected: u32| {
        move |kind: u32, theirs: &dyn Fn(Stat, bool) -> bool| {
            assert_eq!(kind, expected);
            ok && theirs(to, false)
        }
    };
    for kind in [LINK, FILE] {
        let pointer = stat(1000, 1000, kind | 0o644);
        let user = |elsewhere| git_user(Some(pointer), unread, elsewhere, folders(true), not_own);
        assert_eq!(user(leads(true, git, kind)), Some((1000, 1000)));
        assert_eq!(
            user(leads(true, stat(0, 0, 0o40755), kind)),
            Some((1000, 1000))
        );
        assert_eq!(user(leads(false, git, kind)), None);
        assert_eq!(user(leads(true, stat(1001, 1001, 0o40755), kind)), None);
        assert_eq!(user(leads(true, stat(1000, 1000, 0o41777), kind)), None);
    }
    // Root's group never counts as root's own.
    let root_git = stat(0, 0, 0o40775);
    let unasked = |_: u32, _: u32| -> bool { unreachable!("never for root") };
    assert_eq!(
        git_user(
            Some(root_git),
            || Some(None),
            nowhere,
            folders(true),
            unasked
        ),
        None
    );

    // A folder that could have been held but couldn't be opened is never
    // read at its path, where another may be by then: as root, no git.
    let dir = std::env::temp_dir().join(format!("hinoko-hold-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    let system = Path::new("/");
    let code = |user: Result<(u32, u32), Failure>| user.map_err(|failure| failure.code);
    assert_eq!(
        code(Hold::Failed.git_user(&dir, system, system)),
        Err(AgentError::NotFound)
    );
    let never = |_: &Path| -> String { unreachable!("no user to look up") };
    assert_eq!(
        Runner::plan(
            true,
            None,
            Hold::Failed.git_user(&dir, system, system).ok(),
            never
        ),
        None
    );
    // Without a folder held open, it is read at its path, and git never
    // runs as root: nothing tells who can rename the folders above.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for folder in [&dir, &dir.join(".git")] {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let git_owner = owner(&dir.join(".git")).unwrap();
        assert_eq!(
            code(Hold::Path.git_user(&dir, system, system)),
            if git_owner.0 == 0 {
                Err(AgentError::UnsafeRepository)
            } else {
                Ok(git_owner)
            }
        );
        // Nor where a `commondir` leads, with nothing held to follow it.
        std::fs::write(dir.join(".git/commondir"), "../../other/.git\n").unwrap();
        assert_eq!(
            code(Hold::Path.git_user(&dir, system, system)),
            Err(AgentError::UnsafeRepository)
        );
        // A folder without `.git` is no repository.
        assert_eq!(
            code(Hold::Path.git_user(&dir.join(".git"), system, system)),
            Err(AgentError::NotARepository)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tells_who_belongs_to_a_group() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                      ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n\
                      dev:x:1001:1001::/home/dev:/bin/bash\n\
                      deploy:x:1002:1003::/home/deploy:/bin/bash\n";
    let group = "root:x:0:\n\
                     sudo:x:27:ubuntu,root\n\
                     www-data:x:33:dev\n\
                     ubuntu:x:1000:\n\
                     dev:x:1001:\n\
                     team:x:1003:dev\n\
                     ghosts:x:1004:ghost\n";
    let only = |gid, uid| only_member(passwd, group, gid, uid);
    // A user's own group, and one that lists them and root alone.
    assert!(only(1000, 1000));
    assert!(only(27, 1000));
    // Another user's primary group, or one that lists another user.
    assert!(!only(1000, 1001));
    assert!(!only(33, 1001), "www-data's own");
    assert!(!only(1003, 1001), "deploy's primary group");
    assert!(!only(1003, 1002), "lists dev");
    // A member or group the system doesn't list.
    assert!(!only(1004, 1001));
    assert!(!only(4242, 4242));
}

/// The folder is held open when the system has a `/proc`, read at its
/// path when it has none, and unknown when it can't be opened.
#[cfg(target_os = "linux")]
#[test]
fn holds_the_repository_s_folder() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("hinoko-open-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let system = Path::new("/");
    let Hold::Held(pinned) = Pinned::open(&dir, system) else {
        panic!("the folder is held open");
    };
    assert_eq!(pinned.git_stat(), stat_at(&dir.join(".git")));
    // A folder of the test's user: only root may rename it when that
    // user is root (`/tmp` is sticky).
    let root_only = |stat: Stat| only_theirs(stat, 0, true, |_| false);
    assert_eq!(pinned.folders_are(system, &root_only), is_root());
    // The config in the `.git`, once there is one.
    assert_eq!(pinned.config_stat(), Some(None));
    std::fs::write(dir.join(".git/config"), "").unwrap();
    let config = pinned.config_stat().flatten();
    assert_eq!(config, stat_at(&dir.join(".git/config")));
    assert!(config.is_some());
    // At its path, a `config` link is never followed.
    std::fs::rename(dir.join(".git/config"), dir.join(".git/config.orig")).unwrap();
    std::os::unix::fs::symlink("config.orig", dir.join(".git/config")).unwrap();
    assert_eq!(config_at(&dir.join(".git"), "config"), None);
    std::os::unix::fs::symlink("config.orig", dir.join(".git/config.worktree")).unwrap();
    assert_eq!(config_at(&dir.join(".git"), "config.worktree"), None);
    assert!(matches!(
        Pinned::open(&dir.join("gone"), system),
        Hold::Failed
    ));
    // A system without `/proc`: git works on the path.
    assert!(matches!(Pinned::open(&dir, &dir), Hold::Path));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plans_how_git_runs() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n";
    let host = Path::new("/host");
    let never = |_: &Path| -> String { unreachable!("no user to look up") };

    // Not root: git runs as the agent, whoever owns the repository.
    let as_agent = Runner {
        chroot: None,
        user: None,
        pinned: None,
    };
    let git = Runner::plan(false, Some(host), Some((1000, 1001)), never);
    assert_eq!(git.as_ref(), Some(&as_agent));
    let git = Runner::plan(false, Some(host), None, never);
    assert_eq!(git.as_ref(), Some(&as_agent), "whatever its owner");

    // Root, the server has git: in the chroot, a user of the server.
    let git = Runner::plan(true, Some(host), Some((1000, 1001)), |system| {
        assert_eq!(system, host, "the server's users");
        passwd.to_owned()
    });
    assert_eq!(
        git,
        Some(Runner {
            chroot: Some(host.to_owned()),
            user: Some(ubuntu()),
            pinned: None,
        })
    );

    // Root, no git on the server: the agent's own git, its own users.
    let git = Runner::plan(true, None, Some((1000, 1001)), |system| {
        assert_eq!(system, Path::new("/"), "the agent's users");
        String::new()
    });
    assert_eq!(
        git,
        Some(Runner {
            chroot: None,
            user: Some(User {
                name: None,
                home: None,
                ..ubuntu()
            }),
            pinned: None,
        })
    );

    // Root, and a repository of root's: git runs as root.
    let git = Runner::plan(true, Some(host), Some((0, 0)), |_| passwd.to_owned()).unwrap();
    assert!(git.as_root());

    // Root, and an owner that cannot be read: no git at all, rather
    // than as root on a folder another user may have put there.
    assert_eq!(Runner::plan(true, Some(host), None, never), None);
    assert_eq!(Runner::plan(true, None, None, never), None);
}

/// An AI agent writes anything in its workspace's clone, a
/// `core.fsmonitor` included: no git runs there on the server, nor a
/// clone into it, its path through a link included.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn runs_no_git_in_an_ai_workspace() {
    let root = std::env::temp_dir().join(format!("hinoko-git-ws-{}", uuid::Uuid::new_v4()));
    let fs = HostFs::new(root.clone());
    let clone = root.join("var/lib/hinoko/workspaces/0b7c/repo");
    repo_with_origin(&clone, "https://example.com/app.git");
    sh(
        &clone,
        &["commit", "--quiet", "--allow-empty", "-m", "first"],
    );
    let witness = root.join("ran");
    let command = format!("touch {}; false", witness.display());
    sh(&clone, &["config", "core.fsmonitor", &command]);
    let linked = root.join("srv-app");
    std::os::unix::fs::symlink(&clone, &linked).unwrap();

    for dir in [&clone, &linked] {
        assert!(Repo::open(&fs, dir).is_none());
        assert!(inspect(&fs, dir, &ProjectTrack::Branch).await.is_none());
        let refused = Repo::refusal(&fs, dir).unwrap();
        assert_eq!(refused.code, AgentError::PermissionDenied);
    }
    let refused = super::clone(&fs, "https://example.com/app.git", &clone.join("sub"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, AgentError::PermissionDenied);
    assert!(!witness.exists(), "git ran the clone's core.fsmonitor");
    // Next to it, git runs.
    let beside = root.join("srv/app");
    repo_with_origin(&beside, "https://example.com/app.git");
    assert!(Repo::refusal(&fs, &beside).is_none_or(|f| !f.message.contains("AI workspaces")));
    let _ = std::fs::remove_dir_all(&root);
}

/// A clone of AI workspaces' user reached by a path outside their folder,
/// as one swapped for a link after `refuse_inside` read it: the owner of
/// the folder held open refuses it all the same. Root only, like
/// `runs_git_as_root_only_on_root_s_repositories`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn runs_no_git_as_ai_workspaces_user() {
    if !is_root() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hinoko-git-wsu-{}", uuid::Uuid::new_v4()));
    let fs = HostFs::new("/".into());
    let clone = root.join("elsewhere");
    repo_with_origin(&clone, "https://example.com/app.git");
    let witness = clone.join("ran");
    let command = format!("touch {}; false", witness.display());
    sh(&clone, &["config", "core.fsmonitor", &command]);
    let uid = crate::workspaces::UID.to_string();
    let walk = std::process::Command::new("chown")
        .args(["-R", &format!("{uid}:{uid}")])
        .arg(&clone)
        .status()
        .unwrap();
    assert!(walk.success());
    std::fs::set_permissions(
        &root,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .unwrap();

    let refused = Repo::refusal(&fs, &clone).unwrap();
    assert_eq!(refused.code, AgentError::PermissionDenied, "{refused:?}");
    assert!(inspect(&fs, &clone, &ProjectTrack::Branch).await.is_none());
    let refused = super::clone(&fs, "https://example.com/app.git", &clone.join("sub"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, AgentError::PermissionDenied, "{refused:?}");
    assert!(!witness.exists(), "git ran the clone's core.fsmonitor");
    let _ = std::fs::remove_dir_all(&root);
}

/// A repository at `dir` whose `origin` is `url`, that only its owner
/// can write, whatever the umask.
#[cfg(target_os = "linux")]
fn repo_with_origin(dir: &Path, url: &str) {
    std::fs::create_dir_all(dir).unwrap();
    sh(dir, &["init", "--quiet"]);
    sh(dir, &["remote", "add", "origin", url]);
    let locked = std::process::Command::new("chmod")
        .args(["-R", "go-w"])
        .arg(dir)
        .status()
        .unwrap();
    assert!(locked.success());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn works_in_the_folder_whose_owner_it_read() {
    let root = std::env::temp_dir().join(format!("hinoko-pin-{}", uuid::Uuid::new_v4()));
    let (app, moved, other) = (root.join("app"), root.join("app.real"), root.join("other"));
    repo_with_origin(&app, "https://example.com/app.git");
    repo_with_origin(&other, "https://example.com/other.git");
    // Each on its own branch, to tell which one `git status` read.
    sh(&app, &["symbolic-ref", "HEAD", "refs/heads/app"]);
    sh(&other, &["symbolic-ref", "HEAD", "refs/heads/other"]);
    let branch = |status: Option<Status>| status.and_then(|status| status.branch);
    let fs = HostFs::new("/".into());
    let repo = Repo::open(&fs, &app).unwrap();
    // SAFETY: `geteuid` only reads the process's credentials.
    let me = unsafe { libc::geteuid() };
    let pinned = repo.git.pinned.as_ref().expect("the folder is held open");
    assert_eq!(pinned.git_stat().map(|git| git.uid), Some(me));
    let cmd = repo.git.command(Some(&app));
    assert!(args(&cmd).iter().any(|a| a.starts_with("/proc/self/fd/")));

    // Another repository takes the folder's path once its owner was
    // read: git still reads the one it was meant for. `git status` goes
    // back to the work tree by its path, the folder's new one here: as
    // root, that path must be one only root can change.
    std::fs::rename(&app, &moved).unwrap();
    std::fs::rename(&other, &app).unwrap();
    assert_eq!(
        repo.remote_url().await.as_deref(),
        Some("https://example.com/app.git")
    );
    assert_eq!(branch(repo.status().await).as_deref(), Some("app"));
    // Once read again, the path is the other repository.
    let swapped = Repo::open(&fs, &app).unwrap();
    assert_eq!(
        swapped.remote_url().await.as_deref(),
        Some("https://example.com/other.git")
    );
    assert_eq!(branch(swapped.status().await).as_deref(), Some("other"));

    // A folder that went away: as root, no git runs at all.
    let gone = root.join("gone");
    assert_eq!(
        Runner::in_repo(&fs, &gone)
            .err()
            .map(|failure| failure.code),
        is_root().then_some(AgentError::NotFound)
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// As root: git runs as root only on a repository whose `.git` and
/// folder root owns, in folders only root can rename. As another user
/// it checks nothing: CI runs it again as root, through `sudo`, and so
/// does the agent's dev container.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn runs_git_as_root_only_on_root_s_repositories() {
    use std::os::unix::fs::{PermissionsExt, chown, lchown};
    if !is_root() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hinoko-root-{}", uuid::Uuid::new_v4()));
    let fs = HostFs::new("/".into());
    let user = |dir: &Path| Runner::in_repo(&fs, dir).unwrap().user.map(|user| user.uid);
    // Whatever the umask: only root writes in the folders it makes.
    let mode = |dir: &Path, mode: u32| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };

    // Root's repository: git runs as root, and reads it.
    let ours = root.join("ours");
    repo_with_origin(&ours, "https://example.com/ours.git");
    mode(&root, 0o755);
    mode(&ours, 0o755);
    assert_eq!(user(&ours), Some(0));
    let repo = Repo::open(&fs, &ours).unwrap();
    assert!(repo.status().await.is_some());
    // Not once another user can write its `.git` or config: they could
    // put their own commands there, such as `core.fsmonitor`.
    let (git, config) = (ours.join(".git"), ours.join(".git/config"));
    mode(&git, 0o2775);
    assert!(refuses_git(&fs, &ours), "the group writes `.git`");
    mode(&git, 0o1777);
    assert!(refuses_git(&fs, &ours), "sticky or not");
    mode(&git, 0o755);
    mode(&config, 0o664);
    assert!(refuses_git(&fs, &ours), "the group writes it");
    mode(&config, 0o646);
    assert!(refuses_git(&fs, &ours), "others write it");
    mode(&config, 0o644);
    chown(&config, Some(4242), Some(4242)).unwrap();
    assert!(refuses_git(&fs, &ours), "another user's config");
    chown(&config, Some(0), Some(0)).unwrap();
    assert_eq!(user(&ours), Some(0));

    // Another user's: git runs as them.
    let theirs = root.join("theirs");
    repo_with_origin(&theirs, "https://example.com/theirs.git");
    let walk = std::process::Command::new("chown")
        .args(["-R", "4242:4242"])
        .arg(&theirs)
        .status()
        .unwrap();
    assert!(walk.success());
    assert_eq!(user(&theirs), Some(4242));
    let repo = Repo::open(&fs, &theirs).unwrap();
    assert!(repo.status().await.is_some(), "read as its owner");

    // A `.git` of root's in another user's folder: they could swap the
    // `.git`, so no git runs there.
    let mixed = root.join("mixed");
    repo_with_origin(&mixed, "https://example.com/mixed.git");
    chown(&mixed, Some(4242), Some(4242)).unwrap();
    assert!(refuses_git(&fs, &mixed));
    assert!(Repo::open(&fs, &mixed).is_none());
    // Should git run as root there anyway, its own check refuses the
    // repository, even when root's git config trusts every folder.
    let as_root = Runner {
        chroot: None,
        user: Some(User {
            uid: 0,
            gid: 0,
            name: Some("root".into()),
            home: Some("/root".into()),
        }),
        pinned: None,
    };
    let trusting = root.join("trusting.gitconfig");
    std::fs::write(&trusting, "[safe]\n\tdirectory = *\n").unwrap();
    let mut trusted = std::process::Command::new("git");
    trusted
        .env("GIT_CONFIG_GLOBAL", &trusting)
        .arg("-C")
        .arg(&mixed)
        .args(["rev-parse", "--git-dir"]);
    assert!(
        trusted.output().unwrap().status.success(),
        "the config trusts it"
    );
    for repo in [&mixed, &theirs] {
        let mut cmd = as_root.command(Some(repo));
        cmd.env("GIT_CONFIG_GLOBAL", &trusting)
            .args(["rev-parse", "--git-dir"]);
        assert!(run(cmd, COMMAND_TIMEOUT).await.is_err(), "git's own check");
    }

    // Root's repository, swapped for another user's before git starts,
    // without the folder held open: git refuses it too.
    let swapped = root.join("swapped");
    repo_with_origin(&swapped, "https://example.com/swapped.git");
    mode(&swapped, 0o755);
    let mut repo = Repo::open(&fs, &swapped).unwrap();
    assert_eq!(repo.git.user.as_ref().map(|user| user.uid), Some(0));
    repo.git.pinned = None;
    std::fs::rename(&swapped, root.join("swapped.real")).unwrap();
    std::fs::rename(&theirs, &swapped).unwrap();
    assert!(repo.remote_url().await.is_none());
    // A `.git` that links to root's: its link's owner, never root.
    let linked = root.join("linked");
    std::fs::create_dir_all(&linked).unwrap();
    mode(&linked, 0o755);
    std::os::unix::fs::symlink(ours.join(".git"), linked.join(".git")).unwrap();
    lchown(linked.join(".git"), Some(4242), Some(4242)).unwrap();
    assert_eq!(user(&linked), Some(4242));

    // Root's repository and folder in another user's folder, such as a
    // clone of root's in their home: they can rename the folder, and
    // `git status` would go back to whatever has its path. No git runs.
    let home = root.join("home");
    let cloned = home.join("app");
    repo_with_origin(&cloned, "https://example.com/home.git");
    mode(&cloned, 0o755);
    // The same repository, seen from a chroot at `home/server`.
    let server = home.join("server");
    let inside = server.join("app");
    repo_with_origin(&inside, "https://example.com/server.git");
    mode(&server, 0o755);
    mode(&inside, 0o755);
    chown(&home, Some(4242), Some(4242)).unwrap();
    assert!(refuses_git(&fs, &cloned));
    assert!(Repo::open(&fs, &cloned).is_none());
    assert!(refuses_git(&fs, &inside));
    // Folders above the system's root don't count: git can't see them.
    let Hold::Held(pinned) = Pinned::open(&inside, Path::new("/")) else {
        panic!("the folder is held open");
    };
    let root_only = |stat: Stat| only_theirs(stat, 0, true, |_| false);
    assert!(pinned.folders_are(&server, &root_only));
    assert!(!pinned.folders_are(Path::new("/"), &root_only));
    // Nor in a folder of root's that its group can write in, such as
    // `/var/www/app` owned by `root:www-data` with mode 2775.
    let shared = root.join("shared");
    let app = shared.join("app");
    repo_with_origin(&app, "https://example.com/shared.git");
    mode(&app, 0o2775);
    chown(&app, Some(0), Some(33)).unwrap();
    assert!(refuses_git(&fs, &app));
    mode(&app, 0o755);
    mode(&shared, 0o775);
    assert!(refuses_git(&fs, &app));
    // A sticky one, like `/tmp`, keeps others from renaming root's.
    mode(&shared, 0o1777);
    assert_eq!(user(&app), Some(0));
    // The repository's folder counts too: others could rename its `.git`.
    mode(&app, 0o757);
    assert!(refuses_git(&fs, &app));
    let _ = std::fs::remove_dir_all(&root);
}

/// As root: a `.git` link or file counts by the git folder it leads to,
/// with every folder on the way there, and any git folder's `commondir`
/// too.
/// CI runs it as root, like [`runs_git_as_root_only_on_root_s_repositories`].
#[cfg(target_os = "linux")]
#[tokio::test]
async fn follows_a_git_link_or_file_only_where_no_other_can_change_it() {
    use std::os::unix::fs::{PermissionsExt, chown, lchown, symlink};
    if !is_root() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hinoko-gitdir-{}", uuid::Uuid::new_v4()));
    let fs = HostFs::new("/".into());
    let user = |dir: &Path| {
        Runner::in_repo(&fs, dir)
            .ok()
            .and_then(|git| git.user)
            .map(|user| user.uid)
    };
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // A project folder of root's, that only root writes in.
    let project = |name: &str| {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        mode(&dir, 0o755);
        dir
    };
    let gitdir = |dir: &Path, named: &str| {
        std::fs::write(dir.join(".git"), format!("gitdir: {named}\n")).unwrap();
    };
    let lock = |path: &Path| {
        let locked = std::process::Command::new("chmod")
            .args(["-R", "go-w"])
            .arg(path)
            .status()
            .unwrap();
        assert!(locked.success());
    };

    // Root's repository.
    let ours = root.join("ours");
    repo_with_origin(&ours, "https://example.com/ours.git");
    sh(
        &ours,
        &["commit", "--quiet", "--allow-empty", "-m", "first"],
    );
    mode(&root, 0o755);
    mode(&ours, 0o755);
    // Another user's, in their home, with a command git would run.
    let home = root.join("home");
    let evil = home.join("evil");
    repo_with_origin(&evil, "https://example.com/evil.git");
    let witness = root.join("who");
    let command = format!("id -u > {}; false", witness.display());
    sh(&evil, &["config", "core.fsmonitor", &command]);
    let walk = std::process::Command::new("chown")
        .args(["-R", "4242:4242"])
        .arg(&home)
        .status()
        .unwrap();
    assert!(walk.success());

    // A `.git` link of root's to another user's repository: git would
    // run their `core.fsmonitor` as root. No git runs.
    let app = project("app");
    symlink(evil.join(".git"), app.join(".git")).unwrap();
    assert_eq!(user(&app), None);
    assert!(Repo::open(&fs, &app).is_none());
    // Its own owner's link to their own repository: git runs as them.
    let mine = project("mine");
    symlink(evil.join(".git"), mine.join(".git")).unwrap();
    lchown(mine.join(".git"), Some(4242), Some(4242)).unwrap();
    assert_eq!(user(&mine), Some(4242));

    // A link of root's to root's repository: git follows it, as root.
    let linked = project("linked");
    symlink(ours.join(".git"), linked.join(".git")).unwrap();
    assert_eq!(user(&linked), Some(0));
    let repo = Repo::open(&fs, &linked).unwrap();
    assert_eq!(
        repo.remote_url().await.as_deref(),
        Some("https://example.com/ours.git")
    );
    assert!(repo.status().await.is_some());
    let relative = project("relative");
    symlink("../ours/.git", relative.join(".git")).unwrap();
    assert_eq!(user(&relative), Some(0));
    // Not through a link on the way: its target was never checked.
    symlink(&root, root.join("via")).unwrap();
    let through = project("through");
    symlink(root.join("via/ours/.git"), through.join(".git")).unwrap();
    assert_eq!(user(&through), None);
    // Nor to root's repository in a folder another user can rename,
    // such as a clone of root's in their home: they could swap in their
    // own repository at its path.
    let cloned = home.join("cloned");
    repo_with_origin(&cloned, "https://example.com/cloned.git");
    let into_home = project("into-home");
    symlink(cloned.join(".git"), into_home.join(".git")).unwrap();
    assert_eq!(user(&into_home), None);
    // Nor to a git folder another user can write in.
    let open = root.join("open");
    repo_with_origin(&open, "https://example.com/open.git");
    mode(&open, 0o755);
    mode(&open.join(".git"), 0o1777);
    let to_open = project("to-open");
    symlink(open.join(".git"), to_open.join(".git")).unwrap();
    assert_eq!(user(&to_open), None, "sticky or not");
    mode(&open.join(".git"), 0o755);
    assert_eq!(user(&to_open), Some(0));
    chown(open.join(".git/config"), Some(4242), Some(4242)).unwrap();
    assert_eq!(user(&to_open), None, "another user's config");

    // A `.git` file naming another user's repository, absolute or not.
    let named = project("named");
    gitdir(&named, &evil.join(".git").display().to_string());
    assert_eq!(user(&named), None);
    gitdir(&named, "../home/evil/.git");
    assert_eq!(user(&named), None);
    // Root's: git reads it, as root.
    gitdir(&named, &ours.join(".git").display().to_string());
    assert_eq!(user(&named), Some(0));
    gitdir(&named, "../ours/.git");
    assert_eq!(user(&named), Some(0));
    let repo = Repo::open(&fs, &named).unwrap();
    assert!(repo.status().await.is_some());
    // The file belongs to the folder's owner, or root: another user's
    // runs git as them, and one others can write runs none.
    gitdir(&named, "../home/evil/.git");
    lchown(named.join(".git"), Some(4242), Some(4242)).unwrap();
    assert_eq!(user(&named), Some(4242));
    lchown(named.join(".git"), Some(0), Some(0)).unwrap();
    gitdir(&named, "../ours/.git");
    mode(&named.join(".git"), 0o646);
    assert_eq!(user(&named), None);
    mode(&named.join(".git"), 0o644);
    gitdir(&named, "../through/../via/ours/.git");
    assert_eq!(user(&named), None, "a link on the way");

    // A linked worktree of root's repository: its git folder, and the
    // one its `commondir` names.
    let tree = root.join("tree");
    sh(
        &ours,
        &["worktree", "add", "--quiet", tree.to_str().unwrap()],
    );
    lock(&tree);
    lock(&ours.join(".git"));
    assert_eq!(user(&tree), Some(0));
    let repo = Repo::open(&fs, &tree).unwrap();
    let status = repo.status().await.expect("git reads the worktree");
    assert_eq!(status.branch.as_deref(), Some("tree"));
    let common = ours.join(".git/worktrees/tree/commondir");
    mode(&common, 0o646);
    assert_eq!(user(&tree), None, "others write `commondir`");
    mode(&common, 0o644);
    // A `commondir` naming another user's repository.
    std::fs::write(&common, format!("{}\n", evil.join(".git").display())).unwrap();
    assert_eq!(user(&tree), None);

    // A `.git` folder of root's whose `commondir` names another user's
    // repository: git reads that one's config too, worktree or not.
    let plain = root.join("plain");
    repo_with_origin(&plain, "https://example.com/plain.git");
    mode(&plain, 0o755);
    lock(&plain.join(".git"));
    assert_eq!(user(&plain), Some(0));
    let common = plain.join(".git/commondir");
    std::fs::write(&common, "../../home/evil/.git\n").unwrap();
    assert_eq!(user(&plain), None);
    assert!(Repo::open(&fs, &plain).is_none());
    // Naming root's own repository, it counts like a worktree's.
    std::fs::write(&common, format!("{}\n", ours.join(".git").display())).unwrap();
    assert_eq!(user(&plain), Some(0));
    mode(&common, 0o646);
    assert_eq!(user(&plain), None, "others write `commondir`");

    // A `config` link of root's: git follows it, so it counts by the
    // file it points to, with every folder on the way there.
    let configured = root.join("configured");
    repo_with_origin(&configured, "https://example.com/configured.git");
    mode(&configured, 0o755);
    let config = configured.join(".git/config");
    let kept = configured.join(".git/config.orig");
    std::fs::rename(&config, &kept).unwrap();
    symlink("config.orig", &config).unwrap();
    assert_eq!(user(&configured), Some(0));
    let repo = Repo::open(&fs, &configured).unwrap();
    assert_eq!(
        repo.remote_url().await.as_deref(),
        Some("https://example.com/configured.git")
    );
    let relink = |target: &Path| {
        std::fs::remove_file(&config).unwrap();
        symlink(target, &config).unwrap();
    };
    // To another user's file: git would run their `core.fsmonitor` as
    // root. No git runs.
    relink(&evil.join(".git/config"));
    assert_eq!(user(&configured), None);
    assert!(Repo::open(&fs, &configured).is_none());
    // Nor to root's file in a folder another user can change.
    let copy = home.join("config");
    std::fs::copy(&kept, &copy).unwrap();
    relink(&copy);
    assert_eq!(user(&configured), None, "in another user's folder");
    // Nor through a link on the way, or to another link.
    relink(&root.join("via/configured/.git/config.orig"));
    assert_eq!(user(&configured), None, "a link on the way");
    let chained = configured.join(".git/config.link");
    symlink(&copy, &chained).unwrap();
    relink(&chained);
    assert_eq!(user(&configured), None, "a link to a link");
    relink(&kept);
    assert_eq!(user(&configured), Some(0));
    mode(&kept, 0o646);
    assert_eq!(user(&configured), None, "others write the file");
    mode(&kept, 0o644);
    // The git folder a `.git` link leads to counts the same way.
    let to_configured = project("to-configured");
    symlink(configured.join(".git"), to_configured.join(".git")).unwrap();
    assert_eq!(user(&to_configured), Some(0));
    relink(&evil.join(".git/config"));
    assert_eq!(user(&to_configured), None);

    // A `config.worktree` of root's: git reads it after `config` with
    // `extensions.worktreeConfig`, so it counts the same way.
    let split = root.join("split");
    repo_with_origin(&split, "https://example.com/split.git");
    sh(
        &split,
        &["commit", "--quiet", "--allow-empty", "-m", "first"],
    );
    sh(&split, &["config", "extensions.worktreeConfig", "true"]);
    sh(
        &split,
        &["config", "--worktree", "remote.origin.pushurl", "x"],
    );
    mode(&split, 0o755);
    lock(&split.join(".git"));
    let worktree_config = split.join(".git/config.worktree");
    assert!(worktree_config.is_file());
    assert_eq!(user(&split), Some(0));
    assert!(Repo::open(&fs, &split).unwrap().status().await.is_some());
    // Another user's file: no git runs.
    chown(&worktree_config, Some(4242), Some(4242)).unwrap();
    assert_eq!(user(&split), None, "another user's `config.worktree`");
    chown(&worktree_config, Some(0), Some(0)).unwrap();
    mode(&worktree_config, 0o646);
    assert_eq!(user(&split), None, "others write `config.worktree`");
    mode(&worktree_config, 0o644);
    // A link of root's to another user's file, as in #272: git would
    // run their `core.fsmonitor` as root.
    let kept = split.join(".git/config.worktree.orig");
    std::fs::rename(&worktree_config, &kept).unwrap();
    symlink(evil.join(".git/config"), &worktree_config).unwrap();
    assert_eq!(user(&split), None);
    assert!(Repo::open(&fs, &split).is_none());
    // A link to root's own file counts by that file.
    std::fs::remove_file(&worktree_config).unwrap();
    symlink("config.worktree.orig", &worktree_config).unwrap();
    assert_eq!(user(&split), Some(0));
    // A linked worktree's own `config.worktree`, in its git folder.
    let branch = root.join("branch");
    sh(
        &split,
        &["worktree", "add", "--quiet", branch.to_str().unwrap()],
    );
    lock(&branch);
    lock(&split.join(".git"));
    assert_eq!(user(&branch), Some(0));
    // Recent gits copy the main one's when they add the worktree.
    let own = split.join(".git/worktrees/branch/config.worktree");
    let _ = std::fs::remove_file(&own);
    symlink(evil.join(".git/config"), &own).unwrap();
    assert_eq!(user(&branch), None, "the worktree's `config.worktree`");
    assert!(Repo::open(&fs, &branch).is_none());
    assert!(!witness.exists(), "their command never ran");
    let _ = std::fs::remove_dir_all(&root);
}

/// As root: git runs as a repository's owner only when no other user
/// but root can change the repository. CI runs it as root, like
/// [`runs_git_as_root_only_on_root_s_repositories`].
#[cfg(target_os = "linux")]
#[test]
fn runs_git_as_a_user_only_where_no_other_can_change_it() {
    use std::os::unix::fs::{PermissionsExt, chown};
    if !is_root() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hinoko-user-{}", uuid::Uuid::new_v4()));
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let own = |path: &Path, uid: u32, gid: u32| chown(path, Some(uid), Some(gid)).unwrap();
    let give = |path: &Path, owner: &str| {
        let walk = std::process::Command::new("chown")
            .args(["-R", owner])
            .arg(path)
            .status()
            .unwrap();
        assert!(walk.success());
    };
    // The server's users: b and a, each alone in their own group, both
    // in `team`.
    let accounts = root.join("accounts");
    std::fs::create_dir_all(accounts.join("etc")).unwrap();
    std::fs::write(
        accounts.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\n\
             b:x:4242:4242::/home/b:/bin/sh\n\
             a:x:4243:4243::/home/a:/bin/sh\n",
    )
    .unwrap();
    std::fs::write(
        accounts.join("etc/group"),
        "root:x:0:\nb:x:4242:\na:x:4243:\nteam:x:4244:a,b\n",
    )
    .unwrap();
    let system = Path::new("/");
    let user = |dir: &Path| {
        let hold = Pinned::open(dir, system);
        assert!(matches!(hold, Hold::Held(_)));
        let held = hold
            .git_user(dir, system, &accounts)
            .ok()
            .map(|(uid, _)| uid);
        // Read at its path, it comes out the same.
        let at_path = Hold::Path.git_user(dir, system, &accounts).ok();
        assert_eq!(at_path.map(|(uid, _)| uid), held, "at its path");
        held
    };
    mode(&root, 0o755);

    // b's repository in a folder of root's: git runs as b.
    let app = root.join("app");
    repo_with_origin(&app, "https://example.com/app.git");
    give(&app, "4242:4242");
    assert_eq!(user(&app), Some(4242));
    let (git, config) = (app.join(".git"), app.join(".git/config"));
    // b's own group may write it: no one else is in it.
    for path in [&app, &git] {
        mode(path, 0o2775);
    }
    mode(&config, 0o664);
    assert_eq!(user(&app), Some(4242));
    // A group with other users: a could change the repository and run
    // commands as b. No git runs.
    own(&config, 4242, 4244);
    assert_eq!(user(&app), None, "team writes the config");
    own(&config, 4242, 4242);
    own(&git, 4242, 4244);
    assert_eq!(user(&app), None, "team writes `.git`");
    own(&git, 4242, 4242);
    own(&app, 4242, 4244);
    assert_eq!(user(&app), None, "team writes the folder");
    // A sticky folder keeps others from renaming b's `.git`.
    mode(&app, 0o1777);
    assert_eq!(user(&app), Some(4242));
    mode(&app, 0o755);
    // Others write the `.git` or its config.
    mode(&git, 0o757);
    assert_eq!(user(&app), None);
    mode(&git, 0o755);
    mode(&config, 0o646);
    assert_eq!(user(&app), None);
    mode(&config, 0o644);
    assert_eq!(user(&app), Some(4242));
    // Its `config.worktree` counts like its `config`.
    let worktree_config = git.join("config.worktree");
    std::fs::write(&worktree_config, "").unwrap();
    own(&worktree_config, 4242, 4242);
    assert_eq!(user(&app), Some(4242));
    own(&worktree_config, 4243, 4243);
    assert_eq!(user(&app), None, "a's `config.worktree`");
    own(&worktree_config, 4242, 4242);
    mode(&worktree_config, 0o646);
    assert_eq!(user(&app), None, "others write `config.worktree`");
    std::fs::remove_file(&worktree_config).unwrap();
    assert_eq!(user(&app), Some(4242));

    // b's `.git` in a folder of a's: a could swap the `.git`, and git
    // would run their commands as b.
    let mixed = root.join("mixed");
    repo_with_origin(&mixed, "https://example.com/mixed.git");
    give(&mixed, "4242:4242");
    own(&mixed, 4243, 4243);
    assert_eq!(user(&mixed), None);
    let fs = HostFs::new("/".into());
    assert!(refuses_git(&fs, &mixed));
    // Or in a folder of a's further up: a could rename the whole folder.
    let above = root.join("a");
    let nested = above.join("app");
    repo_with_origin(&nested, "https://example.com/nested.git");
    give(&nested, "4242:4242");
    mode(&above, 0o755);
    own(&above, 4243, 4243);
    assert_eq!(user(&nested), None);
    own(&above, 4242, 4242);
    assert_eq!(user(&nested), Some(4242), "b's own");
    let _ = std::fs::remove_dir_all(&root);
}

/// git clones into the parent folder it held open, wherever that folder
/// is by then, not into whatever took its path.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn clones_into_the_parent_held_open() {
    let root = std::env::temp_dir().join(format!("hinoko-into-{}", uuid::Uuid::new_v4()));
    let (origin, parent, moved) = (root.join("origin"), root.join("srv"), root.join("srv.real"));
    std::fs::create_dir_all(&origin).unwrap();
    std::fs::create_dir_all(&parent).unwrap();
    sh(&origin, &["init", "--quiet"]);
    sh(
        &origin,
        &["commit", "--quiet", "--allow-empty", "-m", "one"],
    );
    let fs = HostFs::new("/".into());
    // A parent of the test's own user, which only it writes: as root,
    // git runs as root there.
    let locked = std::process::Command::new("chmod")
        .args(["go-w"])
        .arg(&parent)
        .status()
        .unwrap();
    assert!(locked.success());
    let git = Runner::new(&fs, &parent).unwrap();
    let pinned = git.pinned.as_ref().expect("the parent is held open");
    assert_eq!(pinned.path(), parent);
    assert!(!shared(&fs, &parent));

    // Another folder takes the parent's path once it was checked.
    std::fs::rename(&parent, &moved).unwrap();
    std::fs::create_dir_all(&parent).unwrap();
    let mut cmd = git.remote(Some(&parent), None);
    assert!(args(&cmd).iter().any(|a| a.starts_with("/proc/self/fd/")));
    cmd.args(["clone", "--quiet", "--"]).arg(&origin).arg("app");
    run(cmd, COMMAND_TIMEOUT).await.unwrap();
    assert!(moved.join("app/.git").is_dir(), "in the folder held open");
    assert!(!parent.join("app").exists());

    // A target the agent can't reach is refused before git runs.
    RUNS.with(|runs| runs.set(0));
    let url = "https://example.invalid/app.git";
    let gone = clone(&fs, url, &root.join("gone/app")).await.unwrap_err();
    assert_eq!(gone.code, AgentError::NotFound);
    let taken = clone(&fs, url, &moved.join("app")).await.unwrap_err();
    assert_eq!(taken.code, AgentError::AlreadyExists);
    assert_eq!(RUNS.with(std::cell::Cell::get), 0);
    let _ = std::fs::remove_dir_all(&root);
}

/// As root: git clones only into a folder no other user can change, nor
/// one above it, and as root only into root's. CI runs it as root, like
/// [`runs_git_as_root_only_on_root_s_repositories`].
#[cfg(target_os = "linux")]
#[tokio::test]
async fn clones_only_where_no_other_user_can_change_the_folder() {
    use std::os::unix::fs::{PermissionsExt, chown};
    if !is_root() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hinoko-clone-{}", uuid::Uuid::new_v4()));
    let fs = HostFs::new("/".into());
    let folder = |path: &Path, mode: u32, owner: (u32, u32)| {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        chown(path, Some(owner.0), Some(owner.1)).unwrap();
        path.to_owned()
    };
    let user = |dir: &Path| Runner::new(&fs, dir).map(|git| git.user.map(|user| user.uid));
    let refused = |dir: &Path| user(dir).map_err(|failure| failure.code);
    folder(&root, 0o755, (0, 0));

    // A folder of root's that only root can change, like `/srv` or
    // `/opt`: git clones as root, in that folder held open.
    let srv = folder(&root.join("srv"), 0o755, (0, 0));
    assert_eq!(user(&srv).unwrap(), Some(0));
    assert!(Runner::new(&fs, &srv).unwrap().pinned.is_some());
    assert!(!shared(&fs, &srv));

    // `/srv/shared`, root's with a group that writes in it: its members
    // could rename the clone while root's git writes it.
    let shared_folder = folder(&root.join("shared"), 0o2775, (0, 4244));
    assert_eq!(refused(&shared_folder), Err(AgentError::PermissionDenied));
    assert!(shared(&fs, &shared_folder));
    // Nor in a folder below it: they could rename that one.
    let below = folder(&shared_folder.join("apps"), 0o755, (0, 0));
    assert_eq!(refused(&below), Err(AgentError::PermissionDenied));
    // Nor where everyone writes, sticky or not: someone could make the
    // clone's folder before git does.
    let tmp = folder(&root.join("tmp"), 0o1777, (0, 0));
    assert_eq!(refused(&tmp), Err(AgentError::PermissionDenied));
    // Below a sticky folder, root's own is fine: no one else renames it.
    let kept = folder(&tmp.join("kept"), 0o755, (0, 0));
    assert_eq!(user(&kept).unwrap(), Some(0));
    // No git ran, and nothing was cloned.
    RUNS.with(|runs| runs.set(0));
    let url = "https://example.invalid/app.git";
    for dir in [&shared_folder, &below, &tmp] {
        let failure = clone(&fs, url, &dir.join("app")).await.unwrap_err();
        assert_eq!(failure.code, AgentError::PermissionDenied);
        assert!(!dir.join("app").exists());
    }
    assert_eq!(RUNS.with(std::cell::Cell::get), 0);

    // Another user's folder: git clones as them, unless another user
    // owns a folder above it.
    let home = folder(&root.join("home"), 0o755, (4242, 4242));
    assert_eq!(user(&home).unwrap(), Some(4242));
    let theirs = folder(&root.join("a/app"), 0o755, (4242, 4242));
    folder(&root.join("a"), 0o755, (4243, 4243));
    assert_eq!(refused(&theirs), Err(AgentError::PermissionDenied));

    // A group of b's alone may write b's folder, never root's.
    let accounts = root.join("accounts");
    std::fs::create_dir_all(accounts.join("etc")).unwrap();
    std::fs::write(
        accounts.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nb:x:4242:4242::/home/b:/bin/sh\n",
    )
    .unwrap();
    std::fs::write(accounts.join("etc/group"), "root:x:0:\nb:x:4242:\n").unwrap();
    let system = Path::new("/");
    let owner = |dir: &Path| {
        let held = Pinned::open(dir, system).clone_user(dir, system, &accounts);
        held.map(|(uid, _)| uid).map_err(|failure| failure.code)
    };
    let own = folder(&root.join("b"), 0o2775, (4242, 4242));
    assert_eq!(owner(&own), Ok(4242));
    let roots = folder(&root.join("r"), 0o2775, (0, 4242));
    assert_eq!(owner(&roots), Err(AgentError::PermissionDenied));
    // Root's folder read at its path: git never runs as root there.
    let at_path = Hold::Path.clone_user(&srv, system, &accounts);
    assert_eq!(
        at_path.map_err(|failure| failure.code),
        Err(AgentError::Other)
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn uses_the_owner_s_ssh_command() {
    let repo = std::env::temp_dir().join(format!("hinoko-ssh-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&repo).unwrap();
    sh(&repo, &["init", "--quiet"]);
    let git = Runner {
        chroot: None,
        user: None,
        pinned: None,
    };
    // A core.sshCommand in this machine's own git config, such as the
    // one pointing Git for Windows at OpenSSH, counts like the owner's.
    let machine = std::process::Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["config", "--get", "core.sshCommand"])
        .output()
        .expect("git runs");
    let default = machine
        .stdout
        .trim_ascii()
        .is_empty()
        .then_some(SSH_COMMAND);
    assert_eq!(git.ssh(Some(&repo)).await, default);
    let cmd = git.remote(Some(&repo), Some(SSH_COMMAND));
    assert_eq!(env(&cmd, "GIT_SSH_COMMAND"), Some(SSH_COMMAND));

    // A deploy key of this repository: git applies it, not hinoko's.
    sh(
        &repo,
        &["config", "core.sshCommand", "ssh -i ~/.ssh/deploy_app"],
    );
    assert_eq!(git.ssh(Some(&repo)).await, None);
    let cmd = git.remote(Some(&repo), None);
    assert_eq!(env(&cmd, "GIT_SSH_COMMAND"), None);
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn finds_users_and_the_server_s_git() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      # comment\n\
                      ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n\
                      odd:x:1001:1001::relative:/bin/sh\n";
    assert_eq!(passwd_entry(passwd, 0), Some(("root", "/root")));
    assert_eq!(passwd_entry(passwd, 1000), Some(("ubuntu", "/home/ubuntu")));
    assert_eq!(passwd_entry(passwd, 1001), None);
    assert_eq!(passwd_entry(passwd, 1002), None);

    let root = std::env::temp_dir().join(format!("hinoko-host-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    assert!(!has_git(&root));
    std::fs::write(root.join("usr/bin/git"), "").unwrap();
    assert!(has_git(&root));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reads_the_git_version() {
    assert_eq!(parse_git_version("git version 2.34.1\n"), Some((2, 34)));
    assert_eq!(parse_git_version("git version 1.8.3.1"), Some((1, 8)));
    assert_eq!(
        parse_git_version("git version 2.39.3 (Apple Git-146)"),
        Some((2, 39))
    );
    assert_eq!(parse_git_version("git version 2.15.0"), Some(MIN_GIT));
    assert_eq!(parse_git_version("not git"), None);
    assert_eq!(parse_git_version(""), None);
}

#[test]
fn keeps_a_git_of_2_15_or_newer_or_unknown() {
    assert!(!version_is_recent(Some((2, 14))));
    assert!(!version_is_recent(Some((1, 8))));
    assert!(version_is_recent(Some((2, 15))));
    assert!(version_is_recent(Some((3, 0))));
    assert!(version_is_recent(None));
}

#[cfg(unix)]
#[test]
fn tells_who_owns_a_file() {
    let file = std::env::temp_dir().join(format!("hinoko-owner-{}", uuid::Uuid::new_v4()));
    std::fs::write(&file, "").unwrap();
    // SAFETY: `geteuid` only reads the process's credentials.
    let me = unsafe { libc::geteuid() };
    assert_eq!(owner(&file).map(|(uid, _)| uid), Some(me));
    std::fs::remove_file(&file).unwrap();
    assert_eq!(owner(&file), None);

    // A `.git` linking to root's `/`: the link's owner, not root.
    let repo = std::env::temp_dir().join(format!("hinoko-link-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&repo).unwrap();
    std::os::unix::fs::symlink("/", repo.join(".git")).unwrap();
    assert_eq!(owner(&repo.join(".git")).map(|(uid, _)| uid), Some(me));
    std::fs::remove_dir_all(&repo).unwrap();
}

#[test]
fn parses_git_status() {
    let clean = "# branch.oid 1234abcd\n# branch.head main\n\
                     # branch.upstream origin/main\n# branch.ab +2 -3";
    assert_eq!(
        Status::parse(clean),
        Status {
            oid: Some("1234abcd".into()),
            branch: Some("main".into()),
            behind: Some(3),
            dirty: false,
        }
    );
    // Detached, with an untracked file.
    let detached = "# branch.oid 1234abcd\n# branch.head (detached)\n? notes.txt";
    let status = Status::parse(detached);
    assert_eq!(
        (status.branch, status.behind, status.dirty),
        (None, None, true)
    );
    // Before the first commit, with a staged file; an upstream not counted.
    let initial = "# branch.oid (initial)\n# branch.head main\n# branch.ab +? -?\n\
                       1 A. N... 000000 100644 100644 0000 1111 app.txt";
    let status = Status::parse(initial);
    assert_eq!(
        (status.oid, status.behind, status.dirty),
        (None, None, true)
    );
}

#[test]
fn parses_decorated_log_lines() {
    let line =
        format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00Z{SEP}tag: v1.0, tag: v1.0-rc.1");
    let (commit, tags) = parse_decorated(&line).unwrap();
    assert_eq!(
        (commit.sha.as_str(), tags),
        ("abc", vec!["v1.0", "v1.0-rc.1"])
    );
    let bare = format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00Z{SEP}");
    assert_eq!(parse_decorated(&bare).unwrap().1, Vec::<&str>::new());
    assert!(parse_decorated("gpg: Signature made").is_none());
}

/// Sets the time of `path` and of everything inside it to `at`.
fn age_files(path: &Path, at: SystemTime) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            age_files(&entry.unwrap().path(), at);
        }
    }
    let mut open = std::fs::OpenOptions::new();
    open.write(true);
    // Windows opens a folder only to back it up.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut open, 0x0200_0000);
    // Unix opens a folder only to read it.
    #[cfg(unix)]
    open.write(false).read(true);
    open.open(path).unwrap().set_modified(at).unwrap();
}

#[test]
fn marks_what_git_writes() {
    let repo = std::env::temp_dir().join(format!("hinoko-marks-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&repo).unwrap();
    let fs = HostFs::new(repo.clone());
    let read = || Marks::read(&fs, &repo);
    assert_eq!(read(), None, "no .git");
    // A `.git` file naming a folder that is not there.
    std::fs::write(repo.join(".git"), "gitdir: /srv/app/.git/worktrees/x\n").unwrap();
    assert_eq!(read(), None);
    std::fs::remove_file(repo.join(".git")).unwrap();
    sh(&repo, &["init", "--quiet"]);
    // A kernel may stamp files with a coarse clock, so a commit right
    // after `init` could leave every time as it was: age them first.
    let aged = SystemTime::now() - Duration::from_secs(3600);
    age_files(&repo.join(".git"), aged);
    let later = SystemTime::now() + Duration::from_secs(60);
    let marks = read().unwrap().settled(later);
    assert!(marks.same(&read().unwrap()), "the same until git writes");
    sh(&repo, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
    let committed = read().unwrap();
    assert!(!marks.same(&committed));
    assert!(!marks.same_refs(&committed));
    assert!(marks.same_config(&committed));

    // Read as soon as git wrote, the refs and `HEAD` may change again
    // without their times moving: they count as changed next time.
    let written = std::fs::metadata(repo.join(".git").join("config"))
        .unwrap()
        .modified()
        .unwrap();
    let racy = read().unwrap().settled(written + RACY / 2);
    assert_eq!(
        (racy.head, racy.refs, racy.config),
        (None, None, None),
        "everything was written within `RACY`"
    );
    let racy = read().unwrap();
    let settled = racy.clone().settled(later);
    assert!(settled.same(&racy));
    assert!(!racy.clone().settled(written).same(&racy));
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn follows_a_git_file_inside_the_server_s_root() {
    let base = std::env::temp_dir().join(format!("hinoko-gitfile-{}", uuid::Uuid::new_v4()));
    // The server's root is `srv`; `outside` is past it.
    let (srv, outside) = (base.join("srv"), base.join("outside"));
    let (main, app) = (srv.join("main"), srv.join("app"));
    std::fs::create_dir_all(&main).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    sh(&outside, &["init", "--quiet"]);
    sh(&main, &["init", "--quiet"]);
    sh(&main, &["commit", "--quiet", "--allow-empty", "-m", "one"]);
    let app_path = app.to_str().unwrap();
    sh(
        &main,
        &["worktree", "add", "--quiet", "-b", "app", app_path],
    );
    let fs = HostFs::new(srv.clone());
    let real = |path: &Path| std::fs::canonicalize(path).unwrap();
    let (git, common) = (
        real(&main.join(".git/worktrees/app")),
        real(&main.join(".git")),
    );
    let point = |named: &str| std::fs::write(app.join(".git"), named).unwrap();
    let find = || StateDirs::find(&fs, &app);
    let worktree = || {
        Some(StateDirs {
            git: git.clone(),
            common: common.clone(),
        })
    };

    // A linked worktree: absolute on the server, so under the root the
    // agent sees it in, or relative to the project's folder.
    point("gitdir: /main/.git/worktrees/app\n");
    assert_eq!(find(), worktree());
    point("gitdir: ../main/.git/worktrees/app\r\n");
    assert_eq!(find(), worktree());
    assert!(Marks::read(&fs, &app).is_some());
    // A submodule or a `--separate-git-dir` clone: a whole git folder.
    point("gitdir: ../main/.git");
    let whole = Some(StateDirs {
        git: common.clone(),
        common: common.clone(),
    });
    assert_eq!(find(), whole);

    // Nothing past the root, through `..`, absolute or not.
    point("gitdir: ../../outside/.git");
    assert_eq!(find(), None);
    point("gitdir: /../outside/.git");
    assert_eq!(find(), None);
    // Nor through the worktree's `commondir`.
    let commondir = git.join("commondir");
    std::fs::write(&commondir, "../../../../../outside/.git\n").unwrap();
    point("gitdir: /main/.git/worktrees/app");
    assert_eq!(find(), None);
    // An unreadable `commondir`, a folder missing, a file not naming one.
    std::fs::remove_file(&commondir).unwrap();
    std::fs::create_dir(&commondir).unwrap();
    assert_eq!(find(), None);
    std::fs::remove_dir(&commondir).unwrap();
    std::fs::write(&commondir, "../..\n").unwrap();
    assert_eq!(find(), worktree());
    point("gitdir: /main/.git/worktrees/gone");
    assert_eq!(find(), None);
    point("/main/.git");
    assert_eq!(find(), None);
    point(&format!(
        "gitdir: /main/.git{}",
        "\n".repeat(MAX_POINTER as usize)
    ));
    assert_eq!(find(), None, "too long");

    #[cfg(unix)]
    {
        // Nor through a link to an absolute path, which is the agent's.
        std::os::unix::fs::symlink(&outside, srv.join("link")).unwrap();
        point("gitdir: /link/.git");
        assert_eq!(find(), None);
        // A pipe in place of `.git` is not waited on.
        std::fs::remove_file(app.join(".git")).unwrap();
        let fifo = std::process::Command::new("mkfifo")
            .arg(app.join(".git"))
            .status()
            .unwrap();
        assert!(fifo.success());
        assert_eq!(find(), None);
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn parses_log_lines() {
    let line = format!("abc{SEP}feat: x{SEP}Ada{SEP}2026-12-01T10:00:00+01:00");
    let commit = parse_commit(&line).unwrap();
    assert_eq!(commit.summary, "feat: x");
    assert_eq!(commit.at.to_string(), "2026-12-01T09:00:00Z");
    assert!(parse_commit("garbage").is_none());
    // A commit date past year 9999 in UTC, as `git log` writes it in the
    // commit's own offset: the line is skipped, the scan goes on.
    let line = format!("abc{SEP}feat: x{SEP}Ada{SEP}9999-12-31T23:10:00-01:00");
    assert!(parse_commit(&line).is_none());
}
