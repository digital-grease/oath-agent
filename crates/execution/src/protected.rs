//! Protected paths in a writable workspace.
//!
//! # What is protected
//!
//! Fixed: a `.git` at any depth, a directory, a git file or a link, and the
//! root's `.oath`. Classified: the paths a policy file's `protected_paths`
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
//! directory handles, following no link and entering no `.git`, and each
//! nested `.git` and each classified path it finds that the process's agent
//! holds no standing grant to write is bound read-only over the workspace,
//! after it, as the root's `.git` is. A `.git` or a classified path that is
//! a link refuses the sandbox, since binding it would follow it.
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
/// `.git`, followed by the process and the walk's number.
const RENAMED_SUFFIX: &str = ".oath-quarantined-";

/// How a directory on the way is opened: as a directory, never through a
/// link.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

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
    /// The fixed two alone, a `.git` at any depth and the root's `.oath`.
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
            context: *context,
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
/// writable.
#[derive(Debug, Clone)]
struct Rules {
    globs: Arc<Vec<String>>,
    broker: Option<Arc<dyn CapabilityBroker>>,
    context: CapabilityContext,
}

impl Rules {
    fn granted(&self, relative: &str) -> bool {
        let Some(broker) = &self.broker else {
            return false;
        };
        let Some(scope) = ResourceScope::workspace_path(self.context.workspace_id, relative) else {
            return false;
        };
        broker.holds(&CapabilityRequest {
            principal_id: self.context.principal_id,
            agent_id: self.context.agent_id,
            task_id: self.context.task_id,
            session_id: Some(self.context.session_id),
            workspace_id: Some(self.context.workspace_id),
            capability: protected_path_write(),
            resource_scope: scope,
            operation: None,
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
    /// A `.git` or a classified path is a link, which binding would follow.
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

/// Walk `root` before a writable sandbox is mounted over it, and find every
/// protected path to bind read-only: each nested `.git`, and each classified
/// path `rules` does not leave writable. The root's own `.git` and `.oath` are
/// not among them: the backend binds those whatever is there.
fn walk(root: &Path, rules: &Rules, launching: bool) -> Result<Vec<FoundPath>, WalkRefusal> {
    let io = |e: std::io::Error| WalkRefusal::Io(e.to_string());
    let top = rustix::fs::open(root, DIRECTORY, Mode::empty()).map_err(|e| io(e.into()))?;
    let me = rustix::process::getuid().as_raw();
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
            if git && at_top {
                // The root's own, which the backend binds whatever is there.
                continue;
            }
            if at_top && text.is_some_and(is_oath_name) {
                continue;
            }
            let kind = if git {
                Some(ProtectedPathKind::Git)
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
                // Neither a `.git` nor a path bound read-only is entered:
                // what lies below it is covered by it.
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
                    if launching && owner.is_ok_and(|uid| uid == me) {
                        return Err(WalkRefusal::Unreadable(relative));
                    }
                    tracing::warn!(path = %relative, "a directory in a workspace could not be read for protected paths");
                }
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) if launching => {
                    return Err(WalkRefusal::Changed(relative));
                }
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {}
                Err(errno) => return Err(io(errno.into())),
            }
        }
    }
    found.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(found)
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
    bound: Vec<FoundPath>,
}

impl ProtectedLaunch {
    /// The paths to bind read-only, relative to the workspace's root.
    #[must_use]
    pub fn bound(&self) -> Vec<&str> {
        self.bound.iter().map(|f| f.relative.as_str()).collect()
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
    let bound = walk(root, &rules, true)?;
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
        bound,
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
    /// and what became of each, in the order found; empty when nothing was, or
    /// when the workspace cannot be read, which is logged.
    pub fn check(&self, last: bool) -> Vec<ProtectedPathFound> {
        let mut walks = self
            .walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.finished() {
            return Vec::new();
        }
        if last {
            self.finished
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let found = match walk(&self.launch.root, &self.launch.rules, false) {
            Ok(found) => found,
            Err(refusal) => {
                tracing::warn!(process = %self.process_id, %refusal,
                    "a process's workspace could not be walked for protected paths");
                return Vec::new();
            }
        };
        let created: Vec<FoundPath> = found
            .into_iter()
            .filter(|f| {
                !self
                    .launch
                    .bound
                    .iter()
                    .any(|b| b.relative == f.relative && b.identity == f.identity)
            })
            .collect();
        if created.is_empty() {
            return Vec::new();
        }
        *walks += 1;
        quarantine_all(
            &self.launch.root,
            &created,
            self.process_id,
            *walks,
            &self.quarantine,
        )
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
        if let Some(outcome) = move_aside(&top, found, destination.as_ref(), process_id, walk) {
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
fn move_aside(
    top: &OwnedFd,
    found: &FoundPath,
    destination: Option<&OwnedFd>,
    process_id: ProcessId,
    walk: u32,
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
                    // Another filesystem: renamed in place below.
                    Err(rustix::io::Errno::XDEV) => {}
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
    Some(format!(
        "The process created protected path(s) it was not granted, which the host set aside \
         rather than leave writable: {}{}. Nothing was deleted; a person may move one back. \
         A `.git` is changed through the person, not a process, and a path a policy \
         classifies needs workspace.protected_path_write.",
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
        let found = watch.check(false);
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
        let paths: Vec<String> = watch.check(false).into_iter().map(|f| f.path).collect();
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
        let found = watch.check(true);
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
        let found = walk(root.path(), &watch.launch.rules, false).unwrap();
        // Between the walk and the move, `sub` becomes a link outside.
        std::fs::rename(root.path().join("sub"), root.path().join("was")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();
        let out = quarantine_all(
            root.path(),
            &found,
            watch.process_id(),
            1,
            &watch.quarantine,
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
