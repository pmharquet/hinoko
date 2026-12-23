//! Who can change a repository, or the folder a clone goes into, and so the
//! user git may run as there: see the comment of `git`.

use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use hinoko_protocol::AgentError;
use tokio::process::Command;

#[cfg(target_os = "linux")]
use super::MAX_POINTER;
#[cfg(all(doc, target_os = "linux"))]
use super::state::read_pointer;
use crate::files::Failure;

/// A folder held open, for git to work in through `/proc/self/fd`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub(super) struct Pinned {
    /// The folder's path, seen from the agent, when it was opened.
    path: PathBuf,
    fd: std::sync::Arc<std::os::fd::OwnedFd>,
}

/// Only Linux has `/proc/self/fd`: git works on a folder's path.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Pinned {}

/// The `/etc/passwd` of the system whose root is at `system`.
pub(super) fn read_passwd(system: &Path) -> String {
    std::fs::read_to_string(system.join("etc/passwd")).unwrap_or_default()
}

/// The `/etc/group` of the system whose root is at `system`.
fn read_group(system: &Path) -> String {
    std::fs::read_to_string(system.join("etc/group")).unwrap_or_default()
}

/// A repository's folder, as [`Pinned::open`] finds it. Only Linux holds
/// one open.
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) enum Hold {
    /// Held open: who can change the repository is read from it, and git
    /// starts in it.
    Held(Pinned),
    /// Not Linux, or the system git runs in has no `/proc` to reach a held
    /// folder through: the repository is read at its path, where git works.
    /// Nothing tells that only root can change that path, so git doesn't run
    /// as root there.
    Path,
    /// It could have been held, but could not be opened: gone, or swapped
    /// for something else at that moment. Its owners are unknown.
    Failed,
}

impl Hold {
    /// The user and group git runs as in the repository at `dir`, in the
    /// system whose root is at `system`, see [`git_user`]. The users and
    /// groups that own the server's files are those of the system whose root
    /// is at `accounts`, read only for a folder or file its group can write.
    /// Fails with `NotFound` when the folder can't be opened, with
    /// `NotARepository` when it has no `.git` to read, and with
    /// `UnsafeRepository` when another user can change the repository.
    pub(super) fn git_user(
        &self,
        dir: &Path,
        system: &Path,
        accounts: &Path,
    ) -> Result<(u32, u32), Failure> {
        let own_group = own_group(accounts);
        let no_git = || Failure::new(AgentError::NotARepository, "no .git to read");
        let refused = |message| Failure::new(AgentError::UnsafeRepository, message);
        let changeable = "another user can change the repository, or a folder above it";
        match self {
            Self::Held(pinned) => git_user(
                Some(pinned.git_stat().ok_or_else(no_git)?),
                || pinned.config_stat(),
                |kind, theirs| pinned.leads_to_theirs(kind, system, theirs),
                |theirs| pinned.folders_are(system, theirs),
                own_group,
            )
            .ok_or_else(|| refused(changeable)),
            Self::Path => {
                let git = dir.join(".git");
                let stat = stat_at(&git).ok_or_else(no_git)?;
                if stat.uid == 0 {
                    return Err(refused(
                        "the repository's folder can't be held open, so git doesn't run as root there",
                    ));
                }
                git_user(
                    Some(stat),
                    || config_at(&git, "config"),
                    // Nothing held to follow a link, a `gitdir:` or a
                    // `commondir` from: no git. git reads the
                    // `config.worktree` too, with `extensions.worktreeConfig`.
                    |kind, theirs| {
                        kind == FOLDER
                            && no_commondir(&git)
                            && config_at(&git, "config.worktree").is_some_and(|config| {
                                config.is_none_or(|config| theirs(config, false))
                            })
                    },
                    |theirs| folders_at(dir, system, theirs),
                    own_group,
                )
                .ok_or_else(|| refused(changeable))
            }
            Self::Failed => Err(Failure::new(
                AgentError::NotFound,
                "the repository's folder can't be opened",
            )),
        }
    }

    /// The user and group git clones into the folder at `dir` as: its owner,
    /// when no other user can change the folder or one above it, see
    /// [`only_theirs`] and [`Hold::git_user`]. Another user who could would
    /// rename the clone while git writes it, and git would go on as the
    /// owner, root included, in whatever has its path by then. Unlike a
    /// repository's folder, this one may not let others write in it, even
    /// with the sticky bit: they could make the clone's folder before git
    /// does, and git would clone into theirs. Fails with `NotFound` when the
    /// folder can't be read, and with `PermissionDenied` when another user
    /// can change it. Never root at its path, see [`Hold::Path`].
    pub(super) fn clone_user(
        &self,
        dir: &Path,
        system: &Path,
        accounts: &Path,
    ) -> Result<(u32, u32), Failure> {
        let folder = match self {
            Self::Held(pinned) => pinned.stat(),
            Self::Path => stat_at(dir),
            Self::Failed => None,
        }
        .ok_or_else(|| Failure::new(AgentError::NotFound, "the parent folder does not exist"))?;
        let uid = folder.uid;
        if uid == 0 && matches!(self, Self::Path) {
            return Err(Failure::new(
                AgentError::Other,
                "the folder the clone goes into can't be held open, so git doesn't run as root there",
            ));
        }
        let own_group = own_group(accounts);
        let theirs =
            |stat: Stat| only_theirs(stat, uid, true, |gid| uid != 0 && own_group(gid, uid));
        let unshared = Stat {
            mode: folder.mode & !STICKY,
            ..folder
        };
        let alone = theirs(unshared)
            && match self {
                Self::Held(pinned) => pinned.folders_are(system, &theirs),
                _ => folders_at(dir, system, &theirs),
            };
        if !alone {
            return Err(Failure::new(
                AgentError::PermissionDenied,
                "another user can change the folder the clone goes into, or one above it",
            ));
        }
        Ok((uid, folder.gid))
    }
}

/// Whether no user but `uid` and root belongs to the group `gid`, see
/// [`only_member`], in the system whose root is at `accounts`. Its `passwd`
/// and `group` are read once, for the first folder or file its group can
/// write.
fn own_group(accounts: &Path) -> impl Fn(u32, u32) -> bool + '_ {
    let files = std::cell::OnceCell::new();
    move |gid, uid| {
        let (passwd, group) = files.get_or_init(|| (read_passwd(accounts), read_group(accounts)));
        only_member(passwd, group, gid, uid)
    }
}

/// The user and group git runs as in a repository whose `.git` is `git`: its
/// owner, when no other user can change the repository, see [`only_theirs`].
/// That covers the `.git`, the `config` in it when it is a folder, and the
/// repository's folder and every folder above it, which `folders` walks with
/// the check it gets. A `.git` link or file leads to the git folder git
/// reads, and the `commondir` file of any git folder to another one:
/// `elsewhere` gets the `.git`'s type and checks those folders and the way
/// there with `theirs(stat, folder)`. Another user who could change one of
/// them could put their own repository or config there, and git would run
/// their commands (`core.fsmonitor`) as the owner, root included, whatever
/// its version or config. None too when one of them can't be read.
/// `own_group(gid, uid)` tells whether no user but `uid` and root belongs to
/// a group; it never counts for root.
pub(super) fn git_user(
    git: Option<Stat>,
    config: impl FnOnce() -> Option<Option<Stat>>,
    elsewhere: impl FnOnce(u32, &dyn Fn(Stat, bool) -> bool) -> bool,
    folders: impl FnOnce(&dyn Fn(Stat) -> bool) -> bool,
    own_group: impl Fn(u32, u32) -> bool,
) -> Option<(u32, u32)> {
    let git = git?;
    let uid = git.uid;
    let theirs = |stat: Stat, folder: bool| {
        only_theirs(stat, uid, folder, |gid| uid != 0 && own_group(gid, uid))
    };
    let config_is_theirs =
        || config().is_some_and(|config| config.is_none_or(|config| theirs(config, false)));
    let kind = git.mode & KIND;
    (theirs(git, false)
        && folders(&|folder| theirs(folder, true))
        && (kind != FOLDER || config_is_theirs())
        && elsewhere(kind, &theirs))
    .then_some((git.uid, git.gid))
}

/// The type bits of a file's mode, and their value for a folder, a regular
/// file and a symbolic link.
const KIND: u32 = 0o170_000;
pub(super) const FOLDER: u32 = 0o040_000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) const FILE: u32 = 0o100_000;
pub(super) const LINK: u32 = 0o120_000;
/// The sticky bit of a folder's mode: in it, only a file's owner and the
/// folder's can rename or remove the file.
const STICKY: u32 = 0o1000;

/// Who owns a file, and its mode with its type, as `lstat` reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stat {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: u32,
}

/// Whether no user but `uid` and root can change a file with this owner and
/// mode, or, for a `folder`, rename or remove what `uid` and root own in it.
/// It must be theirs, and neither its group nor others may write it. A
/// folder that others write in passes with the sticky bit, like `/tmp`: they
/// can't rename what they don't own there. Its group may write it when
/// `own_group` says no other user belongs to it, like a user's own group.
/// Only a symbolic link's owner counts: a link is replaced, never changed,
/// and only through the folder it is in. A `folder` must be one: a link
/// there would lead to a folder nothing checked.
pub(super) fn only_theirs(
    stat: Stat,
    uid: u32,
    folder: bool,
    own_group: impl FnOnce(u32) -> bool,
) -> bool {
    const GROUP_WRITES: u32 = 0o020;
    const OTHERS_WRITE: u32 = 0o002;
    let kind = stat.mode & KIND;
    if (stat.uid != 0 && stat.uid != uid) || (folder && kind != FOLDER) {
        return false;
    }
    if kind == LINK || (folder && stat.mode & STICKY != 0) {
        return true;
    }
    stat.mode & OTHERS_WRITE == 0 && (stat.mode & GROUP_WRITES == 0 || own_group(stat.gid))
}

/// Whether no user but `uid` and root belongs to the group `gid`, as a
/// system's `passwd` and `group` files tell: the group is listed, every
/// member it names is one of them, and it is no other user's primary group.
/// Members that only NSS adds (LDAP, SSSD), such as a user whose primary
/// group it is, are not seen: a group these files list counts as theirs
/// alone even then.
pub(super) fn only_member(passwd: &str, group: &str, gid: u32, uid: u32) -> bool {
    let users: Vec<(&str, u32, u32)> = passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                return None;
            }
            Some((fields[0], fields[2].parse().ok()?, fields[3].parse().ok()?))
        })
        .collect();
    let ours = |user: u32| user == uid || user == 0;
    let mut listed = false;
    for fields in group
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
    {
        if fields.len() < 4 || fields[2].parse() != Ok(gid) {
            continue;
        }
        listed = true;
        let members = fields[3]
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty());
        for member in members {
            let user = users.iter().find(|(name, _, _)| *name == member);
            if !user.is_some_and(|&(_, id, _)| ours(id)) {
                return false;
            }
        }
    }
    listed
        && users
            .iter()
            .all(|&(_, id, primary)| primary != gid || ours(id))
}

/// The config file `name` (`config` or `config.worktree`) in the `.git`
/// folder at `git`, read at its path: none when there is none, None when it
/// can't be read or is a link.
pub(super) fn config_at(git: &Path, name: &str) -> Option<Option<Stat>> {
    let config = git.join(name);
    match std::fs::symlink_metadata(&config) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(None),
        // git follows a link: nothing held to follow it from, as for a
        // `.git` link.
        Ok(meta) if meta.file_type().is_symlink() => None,
        _ => stat_at(&config).map(Some),
    }
}

/// Whether the `.git` folder at `git` has no `commondir`, read at its path.
/// git would follow one to another git folder and read its config.
fn no_commondir(git: &Path) -> bool {
    std::fs::symlink_metadata(git.join("commondir"))
        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
}

/// Whether `theirs` holds for the folder at `dir` and every folder above it
/// up to `system`, read at their paths. A link among them fails it, so a
/// project whose path goes through one, such as `/srv` linked to `/data/srv`,
/// runs no git here, where `Pinned::folders_are` follows the real parents.
fn folders_at(dir: &Path, system: &Path, theirs: &dyn Fn(Stat) -> bool) -> bool {
    if !dir.starts_with(system) {
        return false;
    }
    for folder in dir.ancestors() {
        if !stat_at(folder).is_some_and(theirs) {
            return false;
        }
        if folder == system {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
impl Pinned {
    /// The folder at `dir`, held open. Its path only when the system git
    /// runs in, whose root is at `system`, has no `/proc` to reach it
    /// through: a folder that cannot be opened otherwise is never read at
    /// its path, where another may be by then.
    pub(super) fn open(dir: &Path, system: &Path) -> Hold {
        use std::os::unix::fs::OpenOptionsExt;
        if !system.join("proc/self/fd").is_dir() {
            return Hold::Path;
        }
        // `O_PATH`: held, not read, so no permission on the folder is needed.
        let folder = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(dir);
        match folder {
            Ok(folder) => Hold::Held(Self {
                path: dir.to_owned(),
                fd: std::sync::Arc::new(folder.into()),
            }),
            Err(_) => Hold::Failed,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// The folder itself, as held.
    fn stat(&self) -> Option<Stat> {
        use std::os::fd::AsRawFd;
        fstat(self.fd.as_raw_fd()).map(|stat| Stat::of(&stat))
    }

    /// Whether the folder, and every folder above it up to the root of
    /// `system`, pass `theirs`, see [`only_theirs`]: then no other user can
    /// rename the folder or swap its `.git`. Read up from the folder held
    /// open, never at a path. git needs it: `git status`, `switch` or
    /// `checkout` go back into the folder and its `.git` by their paths.
    pub(super) fn folders_are(&self, system: &Path, theirs: &dyn Fn(Stat) -> bool) -> bool {
        use std::os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::fs::MetadataExt,
        };
        /// More folders than any path holds.
        const DEEPEST: usize = 4096;
        let id = |stat: &libc::stat| (stat.st_dev, stat.st_ino);
        let top = std::fs::metadata(system)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        let mut above: Option<OwnedFd> = None;
        let Some(mut folder) = fstat(self.fd.as_raw_fd()) else {
            return false;
        };
        for _ in 0..DEEPEST {
            if !theirs(Stat::of(&folder)) {
                return false;
            }
            if top == Some(id(&folder)) {
                return true;
            }
            let fd = above.as_ref().unwrap_or(&*self.fd).as_raw_fd();
            // SAFETY: the name is a C string, and the folder an open
            // descriptor.
            let parent = unsafe {
                libc::openat(
                    fd,
                    c"..".as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if parent < 0 {
                return false;
            }
            // SAFETY: `openat` just opened it, and nothing else owns it.
            let parent = unsafe { OwnedFd::from_raw_fd(parent) };
            let Some(up) = fstat(parent.as_raw_fd()) else {
                return false;
            };
            // `/` is its own parent: the agent's root, `system` not met.
            if id(&up) == id(&folder) {
                return true;
            }
            folder = up;
            above = Some(parent);
        }
        false
    }

    /// The folder's `.git`, a symbolic link's own like [`stat_at`].
    pub(super) fn git_stat(&self) -> Option<Stat> {
        use std::os::fd::AsRawFd;
        stat_in(self.fd.as_raw_fd(), c".git").ok()
    }

    /// The `config` in the folder's `.git` folder: none when there is none.
    /// None when it can't be read, or `.git` is no folder by then.
    pub(super) fn config_stat(&self) -> Option<Option<Stat>> {
        use std::os::fd::AsRawFd;
        let git = open_folder_in(self.fd.as_raw_fd(), c".git")?;
        match stat_in(git.as_raw_fd(), c"config") {
            Ok(stat) => Some(Some(stat)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(None),
            Err(_) => None,
        }
    }

    /// Whether the git folder the folder's `.git` leads to passes `theirs`,
    /// with the `config` and `config.worktree` in it, and so does the one its
    /// `commondir` file names, as for a linked worktree. A link to either
    /// counts by the file it points to, see [`config_in`]. The `.git` of this
    /// `kind` is that folder ([`FOLDER`]), a link to it ([`LINK`]), or a file
    /// that names it ([`FILE`], `gitdir: <path>`, for a worktree, a submodule
    /// or a `--separate-git-dir` clone). git follows it, and a `commondir` in
    /// any git folder, and reads that folder by its path: another user who
    /// could change it, or rename a folder on the way, could put their own
    /// config there. Followed from the folder held open, see [`reach`], with
    /// absolute paths from the root of `system`, where git runs.
    fn leads_to_theirs(
        &self,
        kind: u32,
        system: &Path,
        theirs: &dyn Fn(Stat, bool) -> bool,
    ) -> bool {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        let held = self.fd.as_raw_fd();
        let named = match kind {
            FOLDER => None,
            LINK => read_link_in(held, c".git"),
            FILE => read_in(held, c".git")
                .ok()
                .and_then(|(_, text)| text.strip_prefix(b"gitdir: ").map(<[u8]>::to_vec)),
            _ => return false,
        };
        if kind != FOLDER && named.is_none() {
            return false;
        }
        let top = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(system);
        let Ok(top) = top.map(std::os::fd::OwnedFd::from) else {
            return false;
        };
        // git reads `config.worktree` after `config` with
        // `extensions.worktreeConfig`, in the git folder of a linked worktree
        // as in the main one's.
        let config_is_theirs = |git: &std::os::fd::OwnedFd| {
            config_in(&top, git, c"config", theirs)
                && config_in(&top, git, c"config.worktree", theirs)
        };
        let git = match named {
            Some(named) => reach(&top, &self.fd, &named, theirs),
            // The `.git` folder itself: its config files may be links too.
            None => open_folder_in(held, c".git"),
        }
        .filter(config_is_theirs);
        let Some(git) = git else {
            return false;
        };
        match read_in(git.as_raw_fd(), c"commondir") {
            Ok((stat, common)) => {
                theirs(stat, false)
                    && reach(&top, &git, &common, theirs)
                        .is_some_and(|common| config_is_theirs(&common))
            }
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        }
    }

    /// Has `cmd` work in the folder: git gets it open, and goes into it with
    /// `-C /proc/self/fd/<fd>`.
    pub(super) fn pass(&self, cmd: &mut Command) {
        use std::os::fd::AsRawFd;
        let fd = std::sync::Arc::clone(&self.fd);
        cmd.arg("-C")
            .arg(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        // SAFETY: between fork and exec, the closure only calls `fcntl`,
        // which is async-signal-safe. It holds the folder, open until the
        // command is dropped.
        unsafe {
            cmd.pre_exec(move || {
                // Opened close-on-exec: only the git started here gets it.
                if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for Pinned {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && std::sync::Arc::ptr_eq(&self.fd, &other.fd)
    }
}

#[cfg(target_os = "linux")]
impl Eq for Pinned {}

/// What `fstat` says of the open file `fd`.
#[cfg(target_os = "linux")]
fn fstat(fd: std::os::fd::RawFd) -> Option<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fstat` writes no more than a `stat` into the buffer.
    let done = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
    // SAFETY: `fstat` succeeded, so it filled `stat`.
    (done == 0).then(|| unsafe { stat.assume_init() })
}

/// What `fstatat` says of `name` in the open folder `fd`: a symbolic link's
/// own.
#[cfg(target_os = "linux")]
fn stat_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<Stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the name is a C string, the folder an open descriptor, and
    // `fstatat` writes no more than a `stat` into the buffer.
    let done = unsafe {
        libc::fstatat(
            fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if done != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded, so it filled `stat`.
    Ok(Stat::of(&unsafe { stat.assume_init() }))
}

/// The folder at `named`, a path in a `.git` link or file or a `commondir`
/// file, held open: relative to the folder `base`, or absolute from `top`,
/// the root of the system git runs in. None unless `theirs(stat, folder)`
/// holds for every folder met on the way, `base` or `top` included, as
/// folders, and for the folder reached as a file others may not add to.
/// Each name is opened in the folder before it, without following a link: a
/// link on the way fails it, as its target was never checked. `..` goes to
/// the real parent, as it does for git, and stays at `top`.
#[cfg(target_os = "linux")]
fn reach(
    top: &std::os::fd::OwnedFd,
    base: &std::os::fd::OwnedFd,
    named: &[u8],
    theirs: &dyn Fn(Stat, bool) -> bool,
) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if named.is_empty() {
        return None;
    }
    let id = |stat: &libc::stat| (stat.st_dev, stat.st_ino);
    let top_id = fstat(top.as_raw_fd()).map(|stat| id(&stat))?;
    let start = if named.starts_with(b"/") { top } else { base };
    let mut here = start.try_clone().ok()?;
    let mut stat = fstat(here.as_raw_fd())?;
    if !theirs(Stat::of(&stat), true) {
        return None;
    }
    for name in named
        .split(|&byte| byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
    {
        let (name, flags) = if name == b".." {
            if id(&stat) == top_id {
                continue;
            }
            (c"..".to_owned(), libc::O_DIRECTORY)
        } else {
            (std::ffi::CString::new(name).ok()?, libc::O_NOFOLLOW)
        };
        // SAFETY: the name is a C string, and the folder an open descriptor.
        let next = unsafe {
            libc::openat(
                here.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | flags,
            )
        };
        if next < 0 {
            return None;
        }
        // SAFETY: `openat` just opened it, and nothing else owns it.
        here = unsafe { OwnedFd::from_raw_fd(next) };
        stat = fstat(here.as_raw_fd())?;
        // A folder, never a link: `O_NOFOLLOW` opened the link itself.
        if !theirs(Stat::of(&stat), true) {
            return None;
        }
    }
    // The git folder: no one else may add their files to it, sticky or not.
    theirs(Stat::of(&stat), false).then_some(here)
}

/// Whether the config file `name` (`config` or `config.worktree`) in the git
/// folder `git`, held open, passes `theirs`, or there is none. git opens it
/// by its path and follows a symbolic link, whoever owns the link: a link
/// counts by the regular file it points to, whose folder is reached like a
/// git folder, see [`reach`], from `git` or from `top`. A link there fails
/// it, as its target was never checked.
#[cfg(target_os = "linux")]
fn config_in(
    top: &std::os::fd::OwnedFd,
    git: &std::os::fd::OwnedFd,
    name: &std::ffi::CStr,
    theirs: &dyn Fn(Stat, bool) -> bool,
) -> bool {
    use std::os::fd::AsRawFd;
    let config = match stat_in(git.as_raw_fd(), name) {
        Ok(config) => config,
        Err(err) => return err.kind() == std::io::ErrorKind::NotFound,
    };
    if !theirs(config, false) {
        return false;
    }
    if config.mode & KIND != LINK {
        return true;
    }
    let Some(target) = read_link_in(git.as_raw_fd(), name) else {
        return false;
    };
    let (folder, name) = match target.iter().rposition(|&byte| byte == b'/') {
        Some(at) => target.split_at(at + 1),
        None => (&b"."[..], &target[..]),
    };
    let Ok(name) = std::ffi::CString::new(name) else {
        return false;
    };
    reach(top, git, folder, theirs).is_some_and(|folder| {
        stat_in(folder.as_raw_fd(), &name)
            .is_ok_and(|file| file.mode & KIND == FILE && theirs(file, false))
    })
}

/// The text of the small regular file `name` in the open folder `fd`,
/// without its line end, and who owns it. Never follows a link, nor waits on
/// a pipe or a device put in its place, see [`read_pointer`].
#[cfg(target_os = "linux")]
fn read_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> std::io::Result<(Stat, Vec<u8>)> {
    use std::{
        io::{Error, ErrorKind, Read},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    let refused = || Error::new(ErrorKind::InvalidData, "not a small regular file");
    // SAFETY: the name is a C string, and the folder an open descriptor.
    let file = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `openat` just opened it, and nothing else owns it.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(file) });
    let stat = fstat(file.as_raw_fd()).ok_or_else(refused)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(refused());
    }
    let mut text = Vec::new();
    file.take(MAX_POINTER + 1).read_to_end(&mut text)?;
    if text.len() as u64 > MAX_POINTER {
        return Err(refused());
    }
    while text.last().is_some_and(|&end| end == b'\n' || end == b'\r') {
        text.pop();
    }
    Ok((Stat::of(&stat), text))
}

/// The folder `name` in the open folder `fd`, held open: none when it is no
/// folder, a link to one included.
#[cfg(target_os = "linux")]
fn open_folder_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: the name is a C string, and the folder an open descriptor.
    let folder = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    // SAFETY: `openat` just opened it, and nothing else owns it.
    (folder >= 0).then(|| unsafe { OwnedFd::from_raw_fd(folder) })
}

/// Where the symbolic link `name` in the open folder `fd` points: none when
/// it is no link, or longer than [`MAX_POINTER`].
#[cfg(target_os = "linux")]
fn read_link_in(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> Option<Vec<u8>> {
    let mut target = vec![0_u8; MAX_POINTER as usize + 1];
    // SAFETY: the name is a C string, the folder an open descriptor, and
    // `readlinkat` writes no more than the buffer's length into it.
    let len =
        unsafe { libc::readlinkat(fd, name.as_ptr(), target.as_mut_ptr().cast(), target.len()) };
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_POINTER as usize)?;
    target.truncate(len);
    Some(target)
}

#[cfg(target_os = "linux")]
impl Stat {
    fn of(stat: &libc::stat) -> Self {
        Self {
            uid: stat.st_uid,
            gid: stat.st_gid,
            mode: stat.st_mode,
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Pinned {
    pub(super) fn open(_dir: &Path, _system: &Path) -> Hold {
        Hold::Path
    }

    pub(super) fn path(&self) -> &Path {
        match *self {}
    }

    fn stat(&self) -> Option<Stat> {
        match *self {}
    }

    pub(super) fn folders_are(&self, _system: &Path, _theirs: &dyn Fn(Stat) -> bool) -> bool {
        match *self {}
    }

    pub(super) fn git_stat(&self) -> Option<Stat> {
        match *self {}
    }

    pub(super) fn config_stat(&self) -> Option<Option<Stat>> {
        match *self {}
    }

    fn leads_to_theirs(
        &self,
        _kind: u32,
        _system: &Path,
        _theirs: &dyn Fn(Stat, bool) -> bool,
    ) -> bool {
        match *self {}
    }

    pub(super) fn pass(&self, _cmd: &mut Command) {
        match *self {}
    }
}

/// Whether the agent runs as root, and so can run git as another user.
#[cfg(unix)]
pub(crate) fn is_root() -> bool {
    // SAFETY: `geteuid` only reads the process's credentials, and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub(crate) fn is_root() -> bool {
    false
}

/// The user and group owning `path`. A symbolic link counts as its own
/// owner's, never its target's: a `.git` that links to a folder of root's,
/// such as `/tmp`, still gets git as whoever made the link.
#[cfg(all(test, unix))]
pub(super) fn owner(path: &Path) -> Option<(u32, u32)> {
    stat_at(path).map(|stat| (stat.uid, stat.gid))
}

/// What `lstat` says of `path`: a symbolic link's own.
#[cfg(unix)]
pub(super) fn stat_at(path: &Path) -> Option<Stat> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some(Stat {
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode(),
    })
}

#[cfg(not(unix))]
pub(super) fn stat_at(_path: &Path) -> Option<Stat> {
    None
}
