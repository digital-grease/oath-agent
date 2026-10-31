//! Protected paths in a writable workspace.
//!
//! # What is protected
//!
//! Fixed: a `.git` at any depth, a directory, a git file or a link, and a
//! `.oath` at any depth. Classified: the paths a policy file's `protected_paths`
//! globs name, at any layer, a project's honoured before trust since it
//! restricts. A path is classified when it, or a directory it lies within,
//! matches one. Nothing else is protected unless a policy file says so: list is
//! examples.
//!
//! # Two planes
//!
//! The file tools refuse a `.git` at any depth and `.oath` always
//! ([`crate::workspace::WorkspaceRoot::is_protected`]); a classified path
//! needs `workspace.protected_path_write` naming it
//! ([`crate::capability::filesystem`]). A process meets the sandbox instead:
//! before a writable workspace is mounted, [`launch_walk`] walks it through
//! directory handles, following no link and entering no `.git` or `.oath`,
//! and each nested `.git`, each nested `.oath` and each classified path it
//! finds that the process's agent holds no standing grant to write is bound
//! read-only over the workspace, after it, as the root's own two are. A
//! `.git`, a `.oath` or a classified path that is a link refuses the
//! sandbox, since binding it would follow it.
//!
//! A nested `.oath` is protected as a nested `.git` is, though only a root's
//! `.oath` is read as policy: a session a person later opens on that
//! subfolder reads it as its project's, so a process that could plant one
//! there could write the policy of a folder it was never given. The file
//! tools already refuse `.oath` at any depth; the sandbox matches them
//! (a judgment call recorded).
//!
//! # Afterwards
//!
//! No unprivileged kernel mechanism refuses a name at its creation, so a
//! process can still make a protected path where none was: `git init`, or a
//! planted `sub/.git/config` whose `core.fsmonitor` would run on the host the
//! next time the person typed a git command in `sub`. When a process ends,
//! and for a long-running one at each of its session's root turns' ends, the
//! host walks again ([`ProtectedWatch::check`]) and quarantines every
//! protected path that is not one bound at launch, the same file at the same
//! path: moved into the host's data directory under the process that made
//! it. Nothing is deleted.
//!
//! A path at a place where one was bound, but another file, is quarantined,
//! as is the bound one found at another place: a process may rename the
//! directory a bound `.git` lies in and make a new one where it was, and the
//! bound one, moved with its directory, was not where its binding was meant
//! to keep it. A path created after launch was never bound, so the process
//! could write it, whoever made it: it is quarantined too.
//!
//! A process could hide what it made from the walk by taking its owner's
//! read or search away from the directory holding it (`chmod 000 sub`), or
//! keep it where it is by taking write away. The launch refuses such a
//! directory the host's user owns, so one found afterwards was made so
//! while the process ran, and the process, running as that user, can make
//! no other. The walk afterwards gives the owner back read and search to
//! look inside, and write to move out of it, nothing else of the mode,
//! through a handle that follows no link, and records each directory so
//! changed; one whose mode cannot be given back is set aside whole
//! (**Provisional**).
//!
//! # A host that stopped first
//!
//! A process's end is recorded only once its workspace has been walked
//! again, so a host that stops before that walk, killed while the process
//! ran or during the walk itself, leaves the process unended. The next
//! host's recovery ends it `LOST` and walks its workspace with
//! [`recover`], judging by what its recorded spec bound.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use oath_core::capability::{Capability, ResourceScope};
use oath_core::event::ProtectedPathFound;
use oath_core::ids::ProcessId;
use oath_core::sandbox::{ProtectedPathKind, QuarantineOutcome};
use oath_core::workspace::{is_git_name, is_oath_name};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};

use crate::broker::{CapabilityBroker, CapabilityRequest};
use crate::capability::CapabilityContext;

/// The most protected paths one launch binds read-only, past which the
/// launch is refused.
///
/// **Provisional**: each is two of bubblewrap's arguments and one bind mount it
/// makes before the command runs, so the bound keeps the launcher's argument
/// list and its setup time small. A workspace holding more nested repositories
/// than this is unusual enough that a person should know. The walk's cost is
/// measured in the launch benchmark.
pub const MAX_BOUND_PATHS: usize = 1000;

/// The most globs one policy file classifies.
///
/// **Provisional.** A policy names a few protected paths; this keeps a
/// project's file from making every path's check long, since each check
/// matches every glob against every directory the path lies within.
pub const MAX_CLASSIFIED_GLOBS: usize = 256;

/// The longest glob a policy file may name, in bytes. **Provisional**, as
/// [`MAX_CLASSIFIED_GLOBS`] is: a path pattern, not a document.
pub const MAX_GLOB_BYTES: usize = 1024;

/// What the host's quarantine is called inside its data directory: one
/// directory per process that made a protected path, and in it one per walk
/// that found any, numbered from 1, holding each path at its place relative
/// to the workspace's root (`<data>/quarantine/<process>/<n>/<path>`).
///
/// **Provisional**: a layout a person can read and move a path back from by
/// hand, since no command restores one.
pub const QUARANTINE_DIR: &str = "quarantine";

/// The suffix a protected path renamed in its own directory is given, when
/// it cannot be moved into the data directory: a name no rule treats as a
/// `.git` or a `.oath`, followed by the process and the walk's number.
const RENAMED_SUFFIX: &str = ".oath-quarantined-";

/// How a directory on the way is opened: as a directory, never through a
/// link.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// How the walk afterwards first takes hold of a directory: a handle that
/// names it without reading it, never through a link, so its mode can be
/// judged, and given back, before it is opened.
const HANDLE: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// An owner's read and search on a directory: what the walk needs to list
/// it and to look at what it holds.
const OWNER_READ_SEARCH: u32 = 0o500;

/// The globs policy files classify as protected, for one root. Shared: the host
/// replaces them when it reads the root's policy files again, and every
/// launcher and file tool over the root sees the new ones.
#[derive(Debug, Clone, Default)]
pub struct ClassifiedPaths {
    globs: Arc<RwLock<Arc<Vec<String>>>>,
}

impl ClassifiedPaths {
    /// None: only the fixed two are protected.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// `globs`, each already checked ([`check_glob`]).
    #[must_use]
    pub fn of(globs: impl IntoIterator<Item = String>) -> Self {
        let classified = Self::default();
        classified.replace(globs.into_iter().collect());
        classified
    }

    /// Replace the globs with `globs`, read again from the files.
    pub fn replace(&self, mut globs: Vec<String>) {
        globs.sort();
        globs.dedup();
        *self
            .globs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(globs);
    }

    /// The globs as they stand.
    #[must_use]
    pub fn globs(&self) -> Arc<Vec<String>> {
        Arc::clone(
            &self
                .globs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Whether `relative`, a workspace-relative path, is classified: it or
    /// a directory it lies within matches a glob.
    #[must_use]
    pub fn classifies(&self, relative: &str) -> bool {
        classified_by(&self.globs(), relative)
    }

    /// The classified path a write to `relative` reaches, the shortest: the
    /// one a grant must name, or name a directory it lies within. `None`
    /// when `relative` is not classified.
    #[must_use]
    pub fn classified_ancestor(&self, relative: &str) -> Option<String> {
        let globs = self.globs();
        let parts: Vec<&str> = relative.split('/').filter(|p| !p.is_empty()).collect();
        (1..=parts.len())
            .map(|n| parts[..n].join("/"))
            .find(|prefix| {
                globs
                    .iter()
                    .any(|g| crate::capability::glob::matches(g, prefix))
            })
    }
}

/// Whether `relative` or a directory it lies within matches one of `globs`.
fn classified_by(globs: &[String], relative: &str) -> bool {
    if globs.is_empty() {
        return false;
    }
    let parts: Vec<&str> = relative.split('/').filter(|p| !p.is_empty()).collect();
    (1..=parts.len()).any(|n| {
        let prefix = parts[..n].join("/");
        globs
            .iter()
            .any(|g| crate::capability::glob::matches(g, &prefix))
    })
}

/// Where a host finds each root's classification: the runtime, which reads
/// the policy files.
pub trait Classifications: Send + Sync + std::fmt::Debug {
    /// The paths `root`'s policy files classify, none for a root this host
    /// has not opened.
    fn classified(&self, root: oath_core::ids::WorkspaceId) -> ClassifiedPaths;
}

/// Check one `protected_paths` glob: a relative, `/`-separated pattern with no
/// empty, `.` or `..` component, no NUL and no control character, at most
/// [`MAX_GLOB_BYTES`] long.
///
/// # Errors
///
/// Says what is wrong, never quoting the glob, which a project's file is a
/// repository's text.
pub fn check_glob(glob: &str) -> Result<(), &'static str> {
    if glob.is_empty() {
        return Err("a protected path is empty");
    }
    if glob.len() > MAX_GLOB_BYTES {
        return Err("a protected path is longer than one may be");
    }
    if glob.starts_with('/') {
        return Err("a protected path is relative to the workspace's root");
    }
    if glob.chars().any(char::is_control) {
        return Err("a protected path holds a control character");
    }
    if glob.split('/').any(|c| matches!(c, "" | "." | "..")) {
        return Err("a protected path has an empty, `.` or `..` component");
    }
    Ok(())
}

/// Which classified paths a process may write, and so which are left
/// writable for it: those its agent holds standing
/// `workspace.protected_path_write` naming, asked of the broker as a view
/// is derived, spending, minting and recording nothing.
#[derive(Debug, Clone, Default)]
pub struct Protection {
    classified: ClassifiedPaths,
    broker: Option<Arc<dyn CapabilityBroker>>,
}

impl Protection {
    /// The fixed two alone, a `.git` and a `.oath` at any depth.
    #[must_use]
    pub fn fixed() -> Self {
        Self::default()
    }

    /// The fixed two and `classified`, every classified path bound
    /// read-only: for a process whose agent's grants are not asked, a
    /// kernel or an extension's.
    #[must_use]
    pub fn classified(classified: ClassifiedPaths) -> Self {
        Self {
            classified,
            broker: None,
        }
    }

    /// The same, a classified path left writable where `broker` says the
    /// process's agent holds standing authority to write it.
    #[must_use]
    pub fn granting(mut self, broker: Arc<dyn CapabilityBroker>) -> Self {
        self.broker = Some(broker);
        self
    }

    /// The classification.
    #[must_use]
    pub fn classification(&self) -> &ClassifiedPaths {
        &self.classified
    }

    fn rules(&self, context: &CapabilityContext) -> Rules {
        Rules {
            globs: self.classified.globs(),
            broker: self.broker.clone(),
            context: Some(*context),
        }
    }
}

/// The capability a classified path's write needs.
#[must_use]
pub fn protected_path_write() -> Capability {
    "workspace.protected_path_write"
        .parse()
        .expect("workspace.protected_path_write is a capability")
}

/// What one walk judges by: the globs, and whose grants say what is
/// writable. A recovery's walk has neither, and no agent to ask for.
#[derive(Debug, Clone)]
struct Rules {
    globs: Arc<Vec<String>>,
    broker: Option<Arc<dyn CapabilityBroker>>,
    context: Option<CapabilityContext>,
}

impl Rules {
    fn granted(&self, relative: &str) -> bool {
        let (Some(broker), Some(context)) = (&self.broker, &self.context) else {
            return false;
        };
        let Some(scope) = ResourceScope::workspace_path(context.workspace_id, relative) else {
            return false;
        };
        broker.holds(&CapabilityRequest {
            principal_id: context.principal_id,
            agent_id: context.agent_id,
            task_id: context.task_id,
            session_id: Some(context.session_id),
            workspace_id: Some(context.workspace_id),
            capability: protected_path_write(),
            resource_scope: scope,
            operation: None,
            process: None,
        })
    }
}

/// What stands at a protected path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundType {
    /// A directory.
    Directory,
    /// A regular file, such as a git file pointing at a repository.
    File,
    /// A symbolic link.
    Link,
    /// Anything else.
    Other,
}

/// One protected path a walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundPath {
    /// The path relative to the workspace's root, `/`-separated.
    pub relative: String,
    /// Its components, as the filesystem names them.
    components: Vec<OsString>,
    /// What made it protected.
    pub kind: ProtectedPathKind,
    /// What stands there.
    pub file_type: FoundType,
    /// Which file it is: its device and inode.
    identity: (u64, u64),
}

impl FoundPath {
    /// Whether its path is UTF-8, so a sandbox's spec can name it.
    fn named(&self) -> bool {
        self.components.iter().all(|c| c.to_str().is_some())
    }
}

/// Why a launch's walk refused its sandbox.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WalkRefusal {
    /// A `.git`, a `.oath` or a classified path is a link, which binding
    /// would follow.
    #[error("{0} is a protected path and a link, which a sandbox cannot bind without following")]
    Link(String),
    /// More than [`MAX_BOUND_PATHS`] to bind.
    #[error("the workspace holds more than {MAX_BOUND_PATHS} protected paths to bind")]
    TooMany,
    /// A directory the host's user owns that the walk cannot read, which
    /// could hide a protected path the process could reach once it changes
    /// the directory's mode.
    #[error("{0} cannot be read, so its protected paths cannot be found")]
    Unreadable(String),
    /// A protected path whose name is not UTF-8, which a spec cannot name.
    #[error("a protected path's name is not UTF-8")]
    Unnamed,
    /// What the walk found changed under it.
    #[error("{0} changed while the workspace was walked")]
    Changed(String),
    /// The workspace could not be read.
    #[error("the workspace could not be walked: {0}")]
    Io(String),
}

/// What one walk found: the protected paths, and the directories whose
/// owner's read and search it gave back to look inside them.
#[derive(Debug, Default)]
struct Found {
    paths: Vec<FoundPath>,
    restored: Vec<String>,
}

/// Walk `root` before a writable sandbox is mounted over it, and find every
/// protected path to bind read-only: each nested `.git`, each nested `.oath`,
/// and each classified path `rules` does not leave writable. The root's own
/// `.git` and `.oath` are not among them: the backend binds those whatever is
/// there.
///
/// Afterwards (`launching` false), a directory the host's user owns that
/// its owner cannot read or search was made so while the process ran,
/// since the launch refuses one: the process, as that user, could hide a
/// `.git` from the walk by `chmod 000` and the person would meet it once
/// they restored the mode. Its owner's read and search are given back
/// through a handle that follows no link, and it is walked as any other;
/// one whose mode cannot be given back is found whole, as
/// [`ProtectedPathKind::Unreadable`], and set aside (**Provisional**). One
/// another user owns is skipped, as the process can neither have made it nor
/// read it.
fn walk(root: &Path, rules: &Rules, launching: bool) -> Result<Found, WalkRefusal> {
    let io = |e: std::io::Error| WalkRefusal::Io(e.to_string());
    let me = rustix::process::getuid().as_raw();
    let mut restored = Vec::new();
    let top = if launching {
        rustix::fs::open(root, DIRECTORY, Mode::empty()).map_err(|e| io(e.into()))?
    } else {
        let handle = rustix::fs::open(root, HANDLE, Mode::empty()).map_err(|e| io(e.into()))?;
        match searchable(&handle, me) {
            Searchable::Open(top, changed) => {
                if changed {
                    restored.push(".".to_owned());
                }
                top
            }
            // The root cannot be set aside: the walk fails, and is logged.
            Searchable::Unrestorable(errno) | Searchable::Refused(errno) => {
                return Err(io(errno.into()));
            }
        }
    };
    let mut found = Vec::new();
    let mut stack: Vec<(OwnedFd, Vec<OsString>)> = vec![(top, Vec::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries: Vec<(OsString, FileType)> = Vec::new();
        let mut listing = rustix::fs::Dir::read_from(&dir).map_err(|e| io(e.into()))?;
        for entry in listing.by_ref() {
            let entry = entry.map_err(|e| io(e.into()))?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            entries.push((
                OsStr::from_bytes(name.to_bytes()).to_owned(),
                entry.file_type(),
            ));
        }
        drop(listing);
        for (name, listed) in entries {
            let mut components = prefix.clone();
            components.push(name.clone());
            let relative = shown(&components);
            let text = name.to_str();
            let at_top = prefix.is_empty();
            let git = text.is_some_and(is_git_name);
            let oath = text.is_some_and(is_oath_name);
            if (git || oath) && at_top {
                // The root's own, which the backend binds whatever is there.
                continue;
            }
            let kind = if git {
                Some(ProtectedPathKind::Git)
            } else if oath {
                Some(ProtectedPathKind::PolicyConfiguration)
            } else if classified_by(&rules.globs, &relative) && !rules.granted(&relative) {
                Some(ProtectedPathKind::Classified)
            } else {
                None
            };
            if let Some(kind) = kind {
                let stat =
                    match rustix::fs::statat(&dir, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(stat) => stat,
                        // Gone under the walk: nothing to bind, or to move.
                        Err(rustix::io::Errno::NOENT) => continue,
                        Err(errno) => return Err(io(errno.into())),
                    };
                found.push(FoundPath {
                    relative,
                    components,
                    kind,
                    file_type: found_type(FileType::from_raw_mode(stat.st_mode)),
                    identity: identity(&stat),
                });
                // No `.git`, no `.oath` and no path bound read-only is
                // entered: what lies below it is covered by it.
                continue;
            }
            let directory = match listed {
                FileType::Directory => true,
                FileType::Unknown => {
                    match rustix::fs::statat(&dir, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(stat) => FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
                        Err(_) => false,
                    }
                }
                _ => false,
            };
            if !directory {
                continue;
            }
            if !launching {
                let handle = match rustix::fs::openat(&dir, name.as_os_str(), HANDLE, Mode::empty())
                {
                    Ok(handle) => handle,
                    // Gone, or no longer a directory: nothing to enter.
                    Err(
                        rustix::io::Errno::NOENT
                        | rustix::io::Errno::LOOP
                        | rustix::io::Errno::NOTDIR,
                    ) => continue,
                    Err(errno) => return Err(io(errno.into())),
                };
                match searchable(&handle, me) {
                    Searchable::Open(next, changed) => {
                        if changed {
                            tracing::warn!(path = %relative,
                                "a directory in a workspace was made unreadable; its owner's read and search were given back");
                            restored.push(relative.clone());
                        }
                        stack.push((next, components));
                    }
                    Searchable::Unrestorable(errno) => {
                        tracing::warn!(path = %relative, %errno,
                            "a directory in a workspace was made unreadable and its mode could not be given back; setting it aside whole");
                        let Ok(stat) = rustix::fs::fstat(&handle) else {
                            continue;
                        };
                        found.push(FoundPath {
                            relative,
                            components,
                            kind: ProtectedPathKind::Unreadable,
                            file_type: FoundType::Directory,
                            identity: identity(&stat),
                        });
                    }
                    Searchable::Refused(errno) => {
                        tracing::warn!(path = %relative, %errno,
                            "a directory in a workspace another user owns could not be read for protected paths");
                    }
                }
                continue;
            }
            match rustix::fs::openat(&dir, name.as_os_str(), DIRECTORY, Mode::empty()) {
                Ok(next) => stack.push((next, components)),
                Err(rustix::io::Errno::NOENT) => {}
                Err(rustix::io::Errno::ACCESS) => {
                    let owner =
                        rustix::fs::statat(&dir, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                            .map(|s| s.st_uid);
                    // One another user owns cannot be read by the process
                    // either, which has this host's user's credentials, nor
                    // its mode changed; one the host's user owns can.
                    if owner.is_ok_and(|uid| uid == me) {
                        return Err(WalkRefusal::Unreadable(relative));
                    }
                    tracing::warn!(path = %relative, "a directory in a workspace could not be read for protected paths");
                }
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    return Err(WalkRefusal::Changed(relative));
                }
                Err(errno) => return Err(io(errno.into())),
            }
        }
    }
    found.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(Found {
        paths: found,
        restored,
    })
}

/// What became of a directory the walk afterwards took hold of.
enum Searchable {
    /// Opened to be listed, and whether its owner's read and search had to
    /// be given back first.
    Open(OwnedFd, bool),
    /// The host's user owns it and cannot read or search it, and its mode
    /// could not be given back.
    Unrestorable(rustix::io::Errno),
    /// Another user owns it and it cannot be opened.
    Refused(rustix::io::Errno),
}

/// Open the directory `handle` names to list it, first giving its owner
/// back read and search when the host's user, `me`, owns it and lacks
/// either. The mode is changed through `handle` itself, which follows no
/// link and names the one directory judged, and the directory is opened
/// through it, so what is changed and what is entered are the same file.
fn searchable(handle: &OwnedFd, me: u32) -> Searchable {
    let stat = match rustix::fs::fstat(handle) {
        Ok(stat) => stat,
        Err(errno) => return Searchable::Refused(errno),
    };
    let owned = stat.st_uid == me;
    let mode = stat.st_mode & 0o7777;
    let mut changed = false;
    if owned && mode & OWNER_READ_SEARCH != OWNER_READ_SEARCH {
        if let Err(errno) = give_back(handle, mode | OWNER_READ_SEARCH) {
            return Searchable::Unrestorable(errno);
        }
        changed = true;
    }
    match rustix::fs::openat(handle, c".", DIRECTORY, Mode::empty()) {
        Ok(dir) => Searchable::Open(dir, changed),
        // Changed again since, or refused despite its mode: not judged.
        Err(errno @ (rustix::io::Errno::ACCESS | rustix::io::Errno::PERM)) if owned => {
            Searchable::Unrestorable(errno)
        }
        Err(errno) => Searchable::Refused(errno),
    }
}

/// Set the mode of the directory `handle` names to `mode`, through
/// `/proc/self/fd`, which reaches the file the handle holds and no other:
/// a handle that only names a file cannot have its mode changed directly,
/// and changing it by name would follow a link put there since.
fn give_back(handle: &OwnedFd, mode: u32) -> rustix::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    #[cfg(test)]
    if tests::REFUSE_GIVING_BACK.with(std::cell::Cell::get) {
        return Err(rustix::io::Errno::PERM);
    }
    let through = format!("/proc/self/fd/{}", handle.as_raw_fd());
    rustix::fs::chmod(through.as_str(), Mode::from_raw_mode(mode))
}

#[allow(clippy::useless_conversion)]
fn identity(stat: &rustix::fs::Stat) -> (u64, u64) {
    (u64::from(stat.st_dev), u64::from(stat.st_ino))
}

const fn found_type(file_type: FileType) -> FoundType {
    match file_type {
        FileType::Directory => FoundType::Directory,
        FileType::RegularFile => FoundType::File,
        FileType::Symlink => FoundType::Link,
        _ => FoundType::Other,
    }
}

/// Components as a `/`-separated path, a name that is not UTF-8 shown with
/// its bytes replaced.
fn shown(components: &[OsString]) -> String {
    components
        .iter()
        .map(|c| c.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// What a launch protected: the paths it binds read-only, and what the walk
/// afterwards judges by.
#[derive(Debug, Clone)]
pub struct ProtectedLaunch {
    root: PathBuf,
    rules: Rules,
    bound: Vec<Bound>,
}

/// One path a launch bound read-only: its place, what made it protected,
/// and which file it was, when that is known. A launch rebuilt from its
/// recorded spec knows the place alone.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bound {
    relative: String,
    kind: Option<ProtectedPathKind>,
    identity: Option<(u64, u64)>,
}

impl Bound {
    /// Whether `found` is this bound path still: at its place, and, when
    /// its file is known, the same file.
    fn is(&self, found: &FoundPath) -> bool {
        self.relative == found.relative
            && self
                .identity
                .is_none_or(|identity| identity == found.identity)
    }
}

impl ProtectedLaunch {
    /// The paths to bind read-only, relative to the workspace's root.
    #[must_use]
    pub fn bound(&self) -> Vec<&str> {
        self.bound.iter().map(|b| b.relative.as_str()).collect()
    }
}

/// Walk a writable workspace at `root` before its sandbox is built, for a
/// process `context` runs under `protection`.
///
/// # Errors
///
/// Returns why the sandbox is refused: a protected path that is a link,
/// more than [`MAX_BOUND_PATHS`] of them, a directory the host's user owns
/// that cannot be read, a protected path whose name is not UTF-8, a
/// directory that changed under the walk, or a workspace that cannot be
/// read.
pub fn launch_walk(
    root: &Path,
    protection: &Protection,
    context: &CapabilityContext,
) -> Result<ProtectedLaunch, WalkRefusal> {
    let rules = protection.rules(context);
    let bound = walk(root, &rules, true)?.paths;
    if let Some(link) = bound.iter().find(|f| f.file_type == FoundType::Link) {
        return Err(WalkRefusal::Link(link.relative.clone()));
    }
    if bound.iter().any(|f| !f.named()) {
        return Err(WalkRefusal::Unnamed);
    }
    if bound.len() > MAX_BOUND_PATHS {
        return Err(WalkRefusal::TooMany);
    }
    Ok(ProtectedLaunch {
        root: root.to_path_buf(),
        rules,
        bound: bound
            .into_iter()
            .map(|found| Bound {
                relative: found.relative,
                kind: Some(found.kind),
                identity: Some(found.identity),
            })
            .collect(),
    })
}

/// Where the host keeps what it quarantines: `<data>/quarantine`, or, for a
/// host that keeps no data directory, nowhere, each path then renamed in
/// its own directory (**Provisional**).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quarantine {
    dir: Option<PathBuf>,
}

impl Quarantine {
    /// In `data_dir`'s [`QUARANTINE_DIR`].
    #[must_use]
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self {
            dir: Some(data_dir.join(QUARANTINE_DIR)),
        }
    }

    /// Nowhere: each path is renamed in its own directory.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Where a process's walks put what they move.
    #[must_use]
    pub fn process_dir(&self, process_id: ProcessId) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .map(|dir| dir.join(process_id.to_string()))
    }
}

/// A process's protected paths, watched from its launch until its end.
#[derive(Debug)]
pub struct ProtectedWatch {
    process_id: ProcessId,
    context: CapabilityContext,
    launch: ProtectedLaunch,
    quarantine: Quarantine,
    /// How many walks found anything, so each gets a directory of its own;
    /// held across a walk, so two never overlap.
    walks: Mutex<u32>,
    finished: std::sync::atomic::AtomicBool,
}

impl ProtectedWatch {
    /// Watch `launch`'s workspace for `process_id`.
    #[must_use]
    pub fn new(
        process_id: ProcessId,
        context: CapabilityContext,
        launch: ProtectedLaunch,
        quarantine: Quarantine,
    ) -> Self {
        Self {
            process_id,
            context,
            launch,
            quarantine,
            walks: Mutex::new(0),
            finished: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The process watched.
    #[must_use]
    pub const fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// Whose authority it ran under.
    #[must_use]
    pub const fn context(&self) -> &CapabilityContext {
        &self.context
    }

    /// Whether its last walk, at its end, has been made.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Walk the workspace again and quarantine every protected path not
    /// bound at launch, the same file at the same path. `last` at the process's
    /// end, after which no turn's end walks it again. Returns what was found
    /// and what became of each, in the order found, and the directories whose
    /// owner's read and search the walk gave back; empty when there were none,
    /// or when the workspace cannot be read, which is logged.
    pub fn check(&self, last: bool) -> Walked {
        let mut walks = self
            .walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.finished() {
            return Walked::default();
        }
        if last {
            self.finished
                .store(true, std::sync::atomic::Ordering::Release);
        }
        walk_again(&self.launch, self.process_id, &self.quarantine, || {
            *walks += 1;
            *walks
        })
    }
}

/// Walk `launch`'s workspace again and quarantine every protected path that
/// is not one it bound, numbering the walk by `number` only when there is
/// something to move.
fn walk_again(
    launch: &ProtectedLaunch,
    process_id: ProcessId,
    quarantine: &Quarantine,
    number: impl FnOnce() -> u32,
) -> Walked {
    let Found { paths, restored } = match walk(&launch.root, &launch.rules, false) {
        Ok(found) => found,
        Err(refusal) => {
            tracing::warn!(process = %process_id, %refusal,
                "a process's workspace could not be walked for protected paths");
            return Walked::default();
        }
    };
    let created: Vec<FoundPath> = paths
        .into_iter()
        .filter(|f| !launch.bound.iter().any(|b| b.is(f)))
        .collect();
    if created.is_empty() {
        return Walked {
            found: Vec::new(),
            restored,
        };
    }
    // The fault matrix's host killed during a walk afterwards: something
    // found, nothing yet moved.
    oath_core::failpoint!("protected.quarantining");
    let mut restored = restored;
    let found = quarantine_all(
        &launch.root,
        &created,
        process_id,
        number(),
        quarantine,
        &mut restored,
    );
    restored.sort();
    restored.dedup();
    Walked { found, restored }
}

/// Walk, for a host's recovery, the workspace at `root` of a process whose
/// host stopped before walking it at the process's end, and quarantine
/// every `.git` and `.oath` at any depth that is not at a place `bound`
/// names, the paths its recorded spec bound read-only, relative to the
/// workspace's root.
///
/// Judged by place alone, since a spec records no file's identity, and by
/// the fixed two alone, since a classified path is a policy's and recovery
/// reads none (**Provisional**). The process has ended: its sandbox was
/// ended first by the recovery's sweep. The walk's number in the quarantine
/// follows any its process's earlier walks made. Returns what was found and
/// what became of each, as [`ProtectedWatch::check`] does; empty when the
/// workspace cannot be read, which is logged.
#[must_use]
pub fn recover(
    root: &Path,
    bound: &[String],
    process_id: ProcessId,
    quarantine: &Quarantine,
) -> Walked {
    let launch = ProtectedLaunch {
        root: root.to_path_buf(),
        rules: Rules {
            globs: Arc::new(Vec::new()),
            broker: None,
            context: None,
        },
        bound: bound
            .iter()
            .map(|relative| Bound {
                relative: relative.clone(),
                kind: None,
                identity: None,
            })
            .collect(),
    };
    walk_again(&launch, process_id, quarantine, || {
        quarantine
            .process_dir(process_id)
            .map_or(1, |dir| next_walk(&dir))
    })
}

/// The number after the highest walk already in a process's quarantine
/// directory, 1 when there is none.
fn next_walk(process_dir: &Path) -> u32 {
    std::fs::read_dir(process_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .max()
        .map_or(1, |highest| highest.saturating_add(1))
}

/// What one walk afterwards did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Walked {
    /// Each protected path found that was not bound at launch, and what
    /// became of it.
    pub found: Vec<ProtectedPathFound>,
    /// The directories, relative to the workspace's root (`.` for the root),
    /// that a process had made unreadable to their owner and whose owner's
    /// read and search the walk gave back to look inside.
    pub restored: Vec<String>,
}

impl Walked {
    /// Whether there is nothing to record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.found.is_empty() && self.restored.is_empty()
    }
}

/// Move each of `created` aside, through directory handles from `root`, and
/// say what became of it. The walk's number, `walk`, names its directory in
/// the quarantine and the suffix of a path renamed in place.
fn quarantine_all(
    root: &Path,
    created: &[FoundPath],
    process_id: ProcessId,
    walk: u32,
    quarantine: &Quarantine,
    restored: &mut Vec<String>,
) -> Vec<ProtectedPathFound> {
    let top = match rustix::fs::open(root, DIRECTORY, Mode::empty()) {
        Ok(top) => top,
        Err(errno) => {
            tracing::warn!(%errno, "a workspace could not be opened to quarantine protected paths");
            return created
                .iter()
                .map(|f| record(f, QuarantineOutcome::LeftInPlace))
                .collect();
        }
    };
    // The walk's own directory in the quarantine, made only now that there
    // is something to put in it.
    let destination =
        quarantine
            .process_dir(process_id)
            .and_then(|dir| match walk_dir(&dir, walk) {
                Ok(fd) => Some(fd),
                Err(error) => {
                    tracing::warn!(%error, "the quarantine could not be made; renaming in place");
                    None
                }
            });
    let mut out = Vec::with_capacity(created.len());
    for found in created {
        // Gone before it could be moved: nothing is there to protect.
        if let Some(outcome) = move_aside(
            &top,
            found,
            destination.as_ref(),
            (process_id, walk),
            restored,
        ) {
            out.push(record(found, outcome));
        }
    }
    out
}

fn record(found: &FoundPath, outcome: QuarantineOutcome) -> ProtectedPathFound {
    ProtectedPathFound {
        path: found.relative.clone(),
        kind: found.kind,
        outcome,
    }
}

/// Make `<process dir>/<walk>`, the process directory first, each `0700`,
/// and open it.
fn walk_dir(process_dir: &Path, walk: u32) -> std::io::Result<OwnedFd> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(process_dir)?;
    let parent = rustix::fs::open(process_dir, DIRECTORY, Mode::empty())?;
    let name = walk.to_string();
    match rustix::fs::mkdirat(&parent, name.as_str(), Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(errno) => return Err(errno.into()),
    }
    Ok(rustix::fs::openat(
        &parent,
        name.as_str(),
        DIRECTORY,
        Mode::empty(),
    )?)
}

/// Move one path aside: into `destination` at its relative place, or, when
/// that is on another filesystem or there is none, renamed in its own
/// directory. `None` when nothing is there any more.
///
/// A directory the path is moved out of that the host's user owns and
/// cannot write is given its owner's write first, through its own handle,
/// and named in `restored`: a process could otherwise keep a `.git` it made
/// where it is by taking write away from the directory holding it
/// (**Provisional**).
fn move_aside(
    top: &OwnedFd,
    found: &FoundPath,
    destination: Option<&OwnedFd>,
    (process_id, walk): (ProcessId, u32),
    restored: &mut Vec<String>,
) -> Option<QuarantineOutcome> {
    let Some((leaf, dirs)) = found.components.split_last() else {
        return Some(QuarantineOutcome::LeftInPlace);
    };
    // Each directory on the way, from the root's handle, never through a
    // link: a directory swapped for one since the walk leaves the path
    // where it is rather than moving something elsewhere.
    let mut parent = match rustix::fs::openat(top, c".", DIRECTORY, Mode::empty()) {
        Ok(fd) => fd,
        Err(_) => return Some(QuarantineOutcome::LeftInPlace),
    };
    for dir in dirs {
        parent = match rustix::fs::openat(&parent, dir.as_os_str(), DIRECTORY, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return None,
            Err(_) => return Some(QuarantineOutcome::LeftInPlace),
        };
    }
    match writable(&parent) {
        Ok(false) => {}
        Ok(true) => {
            let named = if dirs.is_empty() {
                ".".to_owned()
            } else {
                shown(dirs)
            };
            tracing::warn!(path = %named,
                "a directory in a workspace was made unwritable; its owner's write was given back");
            restored.push(named);
        }
        Err(errno) => {
            tracing::warn!(%errno, path = %found.relative,
                "a protected path's directory could not be made writable to set it aside");
            return Some(QuarantineOutcome::LeftInPlace);
        }
    }
    if let Some(destination) = destination {
        match into(destination, dirs) {
            Ok(target) => {
                match rustix::fs::renameat_with(
                    &parent,
                    leaf.as_os_str(),
                    &target,
                    leaf.as_os_str(),
                    RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => return Some(QuarantineOutcome::Moved),
                    Err(rustix::io::Errno::NOENT) => return None,
                    // Another filesystem, or a directory whose own mode
                    // refuses it the change of parent (its `..` is
                    // rewritten, which needs write on it): renamed in
                    // place below, which needs neither.
                    Err(rustix::io::Errno::XDEV | rustix::io::Errno::ACCESS) => {}
                    Err(errno) => {
                        tracing::warn!(%errno, path = %found.relative,
                            "a protected path could not be moved into quarantine");
                        return Some(QuarantineOutcome::LeftInPlace);
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "a directory in the quarantine could not be made");
            }
        }
    }
    let mut renamed = leaf.clone();
    renamed.push(format!("{RENAMED_SUFFIX}{process_id}-{walk}"));
    match rustix::fs::renameat_with(
        &parent,
        leaf.as_os_str(),
        &parent,
        renamed.as_os_str(),
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => Some(QuarantineOutcome::RenamedInPlace),
        Err(rustix::io::Errno::NOENT) => None,
        Err(errno) => {
            tracing::warn!(%errno, path = %found.relative,
                "a protected path could not be renamed in place");
            Some(QuarantineOutcome::LeftInPlace)
        }
    }
}

/// Give the directory `dir` holds its owner's write when the host's user
/// owns it and lacks it, through the handle itself, which names the one
/// directory and follows no link. Whether it was given.
fn writable(dir: &OwnedFd) -> rustix::io::Result<bool> {
    const OWNER_WRITE: u32 = 0o200;
    let stat = rustix::fs::fstat(dir)?;
    let mode = stat.st_mode & 0o7777;
    if stat.st_uid != rustix::process::getuid().as_raw() || mode & OWNER_WRITE != 0 {
        return Ok(false);
    }
    rustix::fs::fchmod(dir, Mode::from_raw_mode(mode | OWNER_WRITE))?;
    Ok(true)
}

/// The directory in the walk's quarantine directory that `dirs` name, each
/// made `0700` where missing, never through a link.
fn into(destination: &OwnedFd, dirs: &[OsString]) -> std::io::Result<OwnedFd> {
    let mut current = rustix::fs::openat(destination.as_fd(), c".", DIRECTORY, Mode::empty())?;
    for dir in dirs {
        match rustix::fs::mkdirat(&current, dir.as_os_str(), Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
        current = rustix::fs::openat(&current, dir.as_os_str(), DIRECTORY, Mode::empty())?;
    }
    Ok(current)
}

/// What the agent is told of protected paths a process created: one line,
/// naming each with what became of it.
#[must_use]
pub fn notice(found: &[ProtectedPathFound]) -> Option<String> {
    if found.is_empty() {
        return None;
    }
    let listed: Vec<String> = found
        .iter()
        .take(oath_core::event::ProtectedPathAttempt::LISTED_PATHS)
        .map(|f| {
            let what = match f.outcome {
                QuarantineOutcome::Moved => "moved into the host's quarantine",
                QuarantineOutcome::RenamedInPlace => "renamed in place",
                QuarantineOutcome::LeftInPlace => "left in place, as it could not be moved",
            };
            format!("{} ({what})", f.path)
        })
        .collect();
    let more = found
        .len()
        .saturating_sub(oath_core::event::ProtectedPathAttempt::LISTED_PATHS);
    let unreadable = if found
        .iter()
        .any(|f| f.kind == ProtectedPathKind::Unreadable)
    {
        " A directory made unreadable is set aside whole when the host cannot look inside it."
    } else {
        ""
    };
    Some(format!(
        "The process created protected path(s) it was not granted, which the host set aside \
         rather than leave writable: {}{}. Nothing was deleted; a person may move one back. \
         A `.git` or a `.oath` is changed through the person, not a process, and a path a \
         policy classifies needs workspace.protected_path_write.{unreadable}",
        listed.join(", "),
        if more > 0 {
            format!(", and {more} more")
        } else {
            String::new()
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Whether giving a directory's mode back is refused, on this
        /// thread, as on a host with no `/proc`: the walk afterwards then
        /// sets the directory aside whole.
        pub(super) static REFUSE_GIVING_BACK: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    fn context() -> CapabilityContext {
        CapabilityContext {
            principal_id: oath_core::ids::PrincipalId::generate(),
            agent_id: oath_core::ids::AgentId::generate(),
            task_id: oath_core::ids::TaskId::generate(),
            session_id: oath_core::ids::SessionId::generate(),
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            operation: None,
        }
    }

    fn bound(root: &Path, protection: &Protection) -> Vec<String> {
        launch_walk(root, protection, &context())
            .unwrap()
            .bound()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    // A `.git` at any depth, a directory or a git file, is found, and nothing
    // inside one is entered; the root's own two are the backend's.
    #[test]
    fn the_walk_finds_every_nested_git_and_enters_none() {
        let root = tempfile::tempdir().unwrap();
        for dir in [".git", ".oath", "a/.git/modules/x/.git", "b/c/.GIT", "d"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        std::fs::write(root.path().join("d/.git"), "gitdir: ../x\n").unwrap();
        assert_eq!(
            bound(root.path(), &Protection::fixed()),
            ["a/.git", "b/c/.GIT", "d/.git"]
        );
    }

    // A judgment call: a `.oath` at any depth is fixed as a nested `.git` is,
    // found as POLICY_CONFIGURATION, a directory or not, in any case, and
    // nothing inside one is entered; the root's own is the backend's.
    #[test]
    fn the_walk_finds_every_nested_oath_and_enters_none() {
        let root = tempfile::tempdir().unwrap();
        for dir in [
            ".oath/policies",
            "a/.oath/policies",
            "b/.OATH",
            "c/.oath/x/.git",
            "d",
        ] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        std::fs::write(root.path().join("d/.oath"), "x").unwrap();
        let launch = launch_walk(root.path(), &Protection::fixed(), &context()).unwrap();
        assert_eq!(launch.bound(), ["a/.oath", "b/.OATH", "c/.oath", "d/.oath"]);
        assert!(
            launch
                .bound
                .iter()
                .all(|f| f.kind == Some(ProtectedPathKind::PolicyConfiguration))
        );
    }

    // A nested `.oath` that is a link refuses the sandbox, as a linked `.git`
    // does, since binding it would follow it.
    #[test]
    fn a_nested_oath_that_is_a_link_refuses_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("sub/.oath")).unwrap();
        assert_eq!(
            launch_walk(root.path(), &Protection::fixed(), &context()).unwrap_err(),
            WalkRefusal::Link("sub/.oath".into())
        );
    }

    // Nested `.oath`s count toward the thousand bound paths with the `.git`s.
    #[test]
    fn nested_oaths_count_toward_the_thousand() {
        let root = tempfile::tempdir().unwrap();
        for n in 0..MAX_BOUND_PATHS {
            let name = if n % 2 == 0 { ".git" } else { ".oath" };
            std::fs::create_dir_all(root.path().join(format!("r{n}/{name}"))).unwrap();
        }
        assert_eq!(
            bound(root.path(), &Protection::fixed()).len(),
            MAX_BOUND_PATHS
        );
        std::fs::create_dir_all(root.path().join("one-more/.oath")).unwrap();
        assert_eq!(
            launch_walk(root.path(), &Protection::fixed(), &context()).unwrap_err(),
            WalkRefusal::TooMany
        );
    }

    // "a `.git` that is a link refuses the sandbox".
    #[test]
    fn a_nested_git_that_is_a_link_refuses_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("sub/.git")).unwrap();
        assert_eq!(
            launch_walk(root.path(), &Protection::fixed(), &context()).unwrap_err(),
            WalkRefusal::Link("sub/.git".into())
        );
    }

    // The walk follows no link, so a link to a directory holding a `.git` is
    // not walked into.
    #[test]
    fn the_walk_follows_no_link() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir(elsewhere.path().join(".git")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("alias")).unwrap();
        assert!(bound(root.path(), &Protection::fixed()).is_empty());
    }

    // A classified path, or one within a classified directory, is bound; the
    // directory is not entered.
    #[test]
    fn a_classified_path_is_found_and_a_classified_directory_is_not_entered() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".github/workflows/sub/.git")).unwrap();
        std::fs::write(root.path().join(".github/workflows/ci.yml"), "x").unwrap();
        std::fs::create_dir_all(root.path().join("deploy")).unwrap();
        std::fs::write(root.path().join("deploy/keys.toml"), "x").unwrap();
        std::fs::write(root.path().join("deploy/readme"), "x").unwrap();
        let classified =
            ClassifiedPaths::of([".github/workflows".to_owned(), "deploy/*.toml".to_owned()]);
        assert_eq!(
            bound(root.path(), &Protection::classified(classified.clone())),
            [".github/workflows", "deploy/keys.toml"]
        );
        assert!(classified.classifies(".github/workflows/ci.yml"));
        assert!(classified.classifies("deploy/keys.toml"));
        assert!(!classified.classifies("deploy/readme"));
        assert_eq!(
            classified.classified_ancestor(".github/workflows/new/x.yml"),
            Some(".github/workflows".to_owned())
        );
    }

    // A provisional thousand bound paths, past which the launch is refused.
    #[test]
    fn more_than_a_thousand_protected_paths_refuse_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        for n in 0..MAX_BOUND_PATHS {
            std::fs::create_dir_all(root.path().join(format!("r{n}/.git"))).unwrap();
        }
        assert_eq!(
            bound(root.path(), &Protection::fixed()).len(),
            MAX_BOUND_PATHS
        );
        std::fs::create_dir_all(root.path().join("one-more/.git")).unwrap();
        assert_eq!(
            launch_walk(root.path(), &Protection::fixed(), &context()).unwrap_err(),
            WalkRefusal::TooMany
        );
    }

    // A directory the host's user owns and cannot read could hide a `.git` the
    // process reaches once it restores the mode.
    #[test]
    fn an_unreadable_directory_the_user_owns_refuses_the_sandbox() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let hidden = root.path().join("hidden");
        std::fs::create_dir_all(hidden.join(".git")).unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refused = launch_walk(root.path(), &Protection::fixed(), &context());
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            refused.unwrap_err(),
            WalkRefusal::Unreadable("hidden".into())
        );
    }

    fn watch(root: &Path, quarantine: Quarantine) -> ProtectedWatch {
        let context = context();
        let launch = launch_walk(root, &Protection::fixed(), &context).unwrap();
        ProtectedWatch::new(ProcessId::generate(), context, launch, quarantine)
    }

    // A `.git` a process created is moved into the data directory under the
    // process, nothing deleted; one bound at launch is left where it is.
    #[test]
    fn a_created_git_is_moved_into_the_quarantine_and_a_bound_one_is_left() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("kept/.git")).unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        std::fs::write(
            root.path().join("sub/.git/config"),
            "[core]\n\tfsmonitor = touch /tmp/pwned\n",
        )
        .unwrap();
        let found = watch.check(false).found;
        assert_eq!(
            found,
            [ProtectedPathFound {
                path: "sub/.git".into(),
                kind: ProtectedPathKind::Git,
                outcome: QuarantineOutcome::Moved,
            }]
        );
        assert!(!root.path().join("sub/.git").exists());
        assert!(root.path().join("kept/.git").is_dir());
        let moved = data
            .path()
            .join(QUARANTINE_DIR)
            .join(watch.process_id().to_string())
            .join("1/sub/.git/config");
        assert!(
            std::fs::read_to_string(moved)
                .unwrap()
                .contains("fsmonitor"),
            "kept whole"
        );
        // A second walk finds nothing new; the last stops the watch.
        assert!(watch.check(true).is_empty());
        std::fs::create_dir_all(root.path().join("late/.git")).unwrap();
        assert!(watch.check(false).is_empty(), "no walk after the last");
    }

    // A host that stopped before walking a process's workspace leaves the walk
    // to the next host's recovery, which judges by the places the recorded spec
    // bound: a `.git` and a `.oath` created anywhere else are quarantined, one
    // at a bound place is left, a classified path is not judged (recovery reads
    // no policy), and the walk takes the number after the process's earlier
    // walks.
    #[test]
    fn a_recovery_walk_quarantines_what_was_not_bound_and_numbers_after_earlier_walks() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let quarantine = Quarantine::in_data_dir(data.path());
        let process = ProcessId::generate();
        std::fs::create_dir_all(root.path().join("kept/.git")).unwrap();
        std::fs::create_dir_all(root.path().join("planted/.git")).unwrap();
        std::fs::write(
            root.path().join("planted/.git/config"),
            "[core]\n\tfsmonitor = touch /tmp/pwned\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join("deep/er/.oath/policies")).unwrap();
        std::fs::write(root.path().join("secrets.env"), "x").unwrap();
        std::fs::create_dir_all(quarantine.process_dir(process).unwrap().join("2")).unwrap();

        let walked = recover(root.path(), &["kept/.git".to_owned()], process, &quarantine);
        let mut found = walked.found.clone();
        found.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(
            found,
            [
                ProtectedPathFound {
                    path: "deep/er/.oath".into(),
                    kind: ProtectedPathKind::PolicyConfiguration,
                    outcome: QuarantineOutcome::Moved,
                },
                ProtectedPathFound {
                    path: "planted/.git".into(),
                    kind: ProtectedPathKind::Git,
                    outcome: QuarantineOutcome::Moved,
                },
            ]
        );
        assert!(root.path().join("kept/.git").is_dir(), "a bound place left");
        assert!(
            root.path().join("secrets.env").is_file(),
            "nothing classified"
        );
        assert!(!root.path().join("planted/.git").exists());
        let moved = quarantine
            .process_dir(process)
            .unwrap()
            .join("3/planted/.git/config");
        assert!(
            std::fs::read_to_string(moved)
                .unwrap()
                .contains("fsmonitor"),
            "kept whole, after the process's earlier walk"
        );
        assert!(
            recover(root.path(), &["kept/.git".to_owned()], process, &quarantine).is_empty(),
            "a second recovery finds nothing"
        );
        assert!(
            recover(
                &root.path().join("gone"),
                &[],
                process,
                &Quarantine::in_data_dir(data.path())
            )
            .is_empty(),
            "a workspace that cannot be read is logged, not an error"
        );
    }

    // A nested `.oath` a process created, which a session later opened on its
    // folder would read as policy, is moved into the quarantine whole, as a
    // created `.git` is; one bound at launch is left.
    #[test]
    fn a_created_nested_oath_is_moved_into_the_quarantine_and_a_bound_one_is_left() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("kept/.oath")).unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.oath/policies")).unwrap();
        std::fs::write(root.path().join("sub/.oath/policies/x.toml"), "allow\n").unwrap();
        assert_eq!(
            watch.check(false).found,
            [ProtectedPathFound {
                path: "sub/.oath".into(),
                kind: ProtectedPathKind::PolicyConfiguration,
                outcome: QuarantineOutcome::Moved,
            }]
        );
        assert!(!root.path().join("sub/.oath").exists());
        assert!(root.path().join("kept/.oath").is_dir());
        assert!(
            data.path()
                .join(QUARANTINE_DIR)
                .join(watch.process_id().to_string())
                .join("1/sub/.oath/policies/x.toml")
                .is_file()
        );
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    // Provisional: a process that plants `sub/.git` and then makes `sub`
    // unreadable, unsearchable or unwritable does not hide it from the walk
    // afterwards, or keep it from being moved: the owner's read and search are
    // given back to look, and write to move, nothing else of the mode, the
    // `.git` is quarantined, and the directories are named.
    #[test]
    fn a_git_hidden_in_a_directory_made_unreadable_is_still_quarantined() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        std::fs::write(root.path().join("sub/.git/config"), "[core]\n").unwrap();
        std::fs::create_dir_all(root.path().join("nosearch/deeper/.oath")).unwrap();
        std::fs::create_dir_all(root.path().join("open/.git")).unwrap();
        set_mode(&root.path().join("sub"), 0o000);
        set_mode(&root.path().join("nosearch"), 0o620);
        set_mode(&root.path().join("open"), 0o555);
        let walked = watch.check(false);
        assert_eq!(
            walked.found,
            [
                ProtectedPathFound {
                    path: "nosearch/deeper/.oath".into(),
                    kind: ProtectedPathKind::PolicyConfiguration,
                    outcome: QuarantineOutcome::Moved,
                },
                ProtectedPathFound {
                    path: "open/.git".into(),
                    kind: ProtectedPathKind::Git,
                    outcome: QuarantineOutcome::Moved,
                },
                ProtectedPathFound {
                    path: "sub/.git".into(),
                    kind: ProtectedPathKind::Git,
                    outcome: QuarantineOutcome::Moved,
                },
            ]
        );
        assert_eq!(walked.restored, ["nosearch", "open", "sub"]);
        assert_eq!(mode(&root.path().join("sub")), 0o700, "u+rwx only");
        assert_eq!(mode(&root.path().join("nosearch")), 0o720, "u+x only");
        assert_eq!(mode(&root.path().join("open")), 0o755, "u+w only");
        set_mode(&root.path().join("sub"), 0o755);
        assert!(!root.path().join("sub/.git").exists());
    }

    // The workspace's root made unreadable is given back too, named `.`.
    #[test]
    fn a_root_made_unreadable_is_given_back_and_walked() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        set_mode(root.path(), 0o000);
        let walked = watch.check(false);
        let left = mode(root.path());
        set_mode(root.path(), 0o755);
        assert_eq!(walked.restored, ["."]);
        assert_eq!(left, 0o500);
        assert_eq!(walked.found.len(), 1);
        assert!(!root.path().join("sub/.git").exists());
    }

    // Provisional: where the mode cannot be given back, as on a host with no
    // `/proc`, the directory is never skipped: it is set aside whole as
    // UNREADABLE, renamed in place since its own mode refuses it a change of
    // parent, and told.
    #[test]
    fn a_directory_whose_mode_cannot_be_given_back_is_set_aside_whole() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        set_mode(&root.path().join("sub"), 0o000);
        REFUSE_GIVING_BACK.with(|r| r.set(true));
        let walked = watch.check(false);
        REFUSE_GIVING_BACK.with(|r| r.set(false));
        let renamed: Vec<PathBuf> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        for path in &renamed {
            set_mode(path, 0o755);
        }
        assert_eq!(
            walked.found,
            [ProtectedPathFound {
                path: "sub".into(),
                kind: ProtectedPathKind::Unreadable,
                outcome: QuarantineOutcome::RenamedInPlace,
            }]
        );
        assert!(walked.restored.is_empty());
        assert!(!root.path().join("sub").exists());
        assert_eq!(renamed.len(), 1);
        assert!(renamed[0].join(".git").is_dir(), "kept whole");
        assert!(notice(&walked.found).unwrap().contains("set aside whole"));
    }

    // A bound `.git` moved away with its directory, and a new one made where it
    // was, are both quarantined: neither is the bound file at its bound path.
    #[test]
    fn a_bound_git_moved_away_and_one_made_in_its_place_are_both_quarantined() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::rename(root.path().join("sub"), root.path().join("moved")).unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        let paths: Vec<String> = watch
            .check(false)
            .found
            .into_iter()
            .map(|f| f.path)
            .collect();
        assert_eq!(paths, ["moved/.git", "sub/.git"]);
    }

    // "across filesystems decide and record what happens, failing safe without
    // deleting". With no data directory, as across filesystems, the path is
    // renamed in its own directory to a name git does not read.
    #[test]
    fn a_created_git_with_nowhere_to_move_it_is_renamed_in_place() {
        let root = tempfile::tempdir().unwrap();
        let watch = watch(root.path(), Quarantine::none());
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        let found = watch.check(true).found;
        assert_eq!(found[0].outcome, QuarantineOutcome::RenamedInPlace);
        assert!(!root.path().join("sub/.git").exists());
        let renamed: Vec<String> = std::fs::read_dir(root.path().join("sub"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(renamed.len(), 1);
        assert!(!is_git_name(&renamed[0]), "{renamed:?}");
    }

    // "Moving must be safe against races and links": a directory on the way
    // swapped for a link after the walk leaves the path where it is, never
    // moving what the link points at.
    #[test]
    fn a_directory_swapped_for_a_link_before_the_move_is_never_followed() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outside.path().join(".git")).unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        let found = walk(root.path(), &watch.launch.rules, false).unwrap().paths;
        // Between the walk and the move, `sub` becomes a link outside.
        std::fs::rename(root.path().join("sub"), root.path().join("was")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();
        let out = quarantine_all(
            root.path(),
            &found,
            watch.process_id(),
            1,
            &watch.quarantine,
            &mut Vec::new(),
        );
        assert_eq!(out[0].outcome, QuarantineOutcome::LeftInPlace);
        assert!(
            outside.path().join(".git").is_dir(),
            "nothing outside moved"
        );
    }

    #[test]
    fn a_glob_is_relative_and_well_formed() {
        for good in ["a", ".github/workflows/**", "**/*.pem", "deploy/keys.toml"] {
            check_glob(good).unwrap();
        }
        for bad in ["", "/etc", "a//b", "./a", "a/../b", "a\nb"] {
            assert!(check_glob(bad).is_err(), "{bad:?}");
        }
        assert!(check_glob(&"a".repeat(MAX_GLOB_BYTES + 1)).is_err());
    }

    #[test]
    fn a_notice_names_each_path_and_what_became_of_it() {
        assert_eq!(notice(&[]), None);
        let text = notice(&[ProtectedPathFound {
            path: "sub/.git".into(),
            kind: ProtectedPathKind::Git,
            outcome: QuarantineOutcome::Moved,
        }])
        .unwrap();
        assert!(
            text.contains("sub/.git (moved into the host's quarantine)"),
            "{text}"
        );
    }
}
