//! Protected paths in a writable workspace.
//!
//! # What is protected
//!
//! Fixed: a `.git` at any depth, a directory, a git file or a link; a
//! `.oath` at any depth; and a directory git takes as a repository without
//! any `.git`, a `HEAD` with `objects` and `refs` or with a `commondir`,
//! whose `config` git runs as it would a `.git`'s. Classified: the paths a
//! policy file's `protected_paths` globs name, at any layer, a project's
//! honoured before trust since it restricts. A path is classified when it, or a
//! directory it lies within, matches one. A fourth fixed kind, an editor's
//! settings ([`EDITOR_CONFIGURATIONS`]), is treated as a classified path is,
//! whatever the policy files say. A fifth is a file the person's own oath
//! configuration is a link to, among their dotfiles, with every link on the way
//! to it ([`ProtectedPathKind::PersonConfiguration`]): treated as a classified
//! path is, and written by no agent whatever it is granted. Nothing else is
//! protected unless a policy file says so.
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
//! # Channels
//!
//! The walk at launch, under either mount, finds every socket and FIFO it
//! lists, and git's own sockets in each `.git` and each directory git takes as
//! a repository, which it does not enter ([`GIT_SOCKET_NAMES`]), and each is
//! masked by an empty read-only file ([`MaskKind::Channel`]), since a read-only
//! binding leaves a socket connectable. A socket made after launch is
//! Landlock's ([`crate::sandbox::landlock`]).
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
//! # The person's configuration
//!
//! A person saves theirs while a process runs, and most editors save by
//! putting another file in the place of the one that was there. That takes
//! away whatever was mounted over it in a sandbox, so a file bound read-only
//! by itself is writable from then on. So the directory it lies in is bound
//! instead, which holds whatever is put in it, and where that is
//! the workspace's own root the whole workspace is read-only to the process.
//! The walk afterwards then knows whose a file is: one in the directory that
//! was bound is the person's and is left, and one in another at its place is
//! the process's and is quarantined.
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

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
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
use crate::reserved::KeptHere;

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

/// How a `.git/config` is opened to be judged for a credential: never
/// through a link, and never waiting on a FIFO.
const CONFIG: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// An owner's read and search on a directory: what the walk needs to list
/// it and to look at what it holds.
const OWNER_READ_SEARCH: u32 = 0o500;

/// An editor's settings, the fourth fixed protected kind
/// ([`ProtectedPathKind::EditorConfiguration`]): each a name one component of a
/// path is matched against, in any case and in its 8.3 short form, as a `.git`
/// is. `.vscode`, `.zed` and `.idea` are named; `.devcontainer` and
/// `*.code-workspace` are a choice open to correction, since each runs on
/// the host from the same act of opening the folder (a `devcontainer.json`'s
/// `initializeCommand`, a workspace file's tasks).
pub const EDITOR_CONFIGURATIONS: &[&str] = &[
    ".vscode",
    ".zed",
    ".idea",
    ".devcontainer",
    "*.code-workspace",
];

/// git's own sockets inside a `.git`, which the walk does not enter: each
/// is masked where it stands as a socket or a FIFO.
///
/// **Provisional**: git's documented daemon socket, the built-in file
/// system monitor's (`git fsmonitor--daemon`), which it makes in the
/// repository's own directory. A `.git` holding another socket is rare, is
/// recorded as not closed, and is refused by Landlock's restriction where the
/// kernel offers it, whatever its name.
pub const GIT_SOCKET_NAMES: &[&str] = &["fsmonitor--daemon.ipc"];

/// Whether `name`, one path component, is an editor's settings
/// ([`EDITOR_CONFIGURATIONS`]): in any case, and by an 8.3 short name any
/// of them could have been shortened to, which can be wrong only by asking.
#[must_use]
pub fn is_editor_configuration_name(name: &str) -> bool {
    EDITOR_CONFIGURATIONS
        .iter()
        .any(|pattern| crate::capability::glob::matches_folded(pattern, name))
}

/// The editor's settings `relative`, a workspace-relative path, is or lies
/// within, the shortest: the path a grant must name, or name a directory it
/// lies within. `None` when it is none.
#[must_use]
pub fn editor_configuration(relative: &str) -> Option<String> {
    let parts: Vec<&str> = relative.split('/').filter(|p| !p.is_empty()).collect();
    parts
        .iter()
        .position(|part| is_editor_configuration_name(part))
        .map(|at| parts[..=at].join("/"))
}

/// The globs policy files classify as protected, for one root
/// the secret paths they add and exempt (`crate::secret_paths`). Shared: the
/// host replaces them when it reads the root's policy files again, and every
/// launcher, walker and file tool over the root sees the new ones.
#[derive(Debug, Clone, Default)]
pub struct ClassifiedPaths {
    globs: Arc<RwLock<Arc<Vec<String>>>>,
    secrets: crate::secret_paths::SecretPaths,
    configuration: Option<Arc<LinkedConfiguration>>,
}

/// What of the configuration is kept in one root, a link in its own folder leading to it.
#[derive(Debug)]
struct LinkedConfiguration {
    root: PathBuf,
    /// What the host keeps from every agent, which knows where the configuration is.
    reserved: crate::held::Held<crate::reserved::ReservedDirectories>,
    /// As it was found when last looked for, relative to the root.
    found: RwLock<Arc<Vec<KeptHere>>>,
}

impl ClassifiedPaths {
    /// None: only the fixed two are protected, and the built-in secret
    /// paths are secret.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Everything: every path protected and every path secret, what a root
    /// whose policy files cannot be read is taken to classify by a caller
    /// that must have an answer, so none of it is written, read whole or
    /// stored by less than its files say.
    #[must_use]
    pub fn everything() -> Self {
        let classified = Self::of(["**".to_owned()]);
        classified.replace_secrets(vec!["**".to_owned()], Vec::new());
        classified
    }

    /// The same, for the root at `root`: a file there that the configuration `reserved` knows of
    /// is a link to is no agent's to write.
    #[must_use]
    pub fn keeping_configuration(
        mut self,
        root: &Path,
        reserved: crate::held::Held<crate::reserved::ReservedDirectories>,
    ) -> Self {
        self.configuration = Some(Arc::new(LinkedConfiguration {
            root: root.to_path_buf(),
            reserved,
            found: RwLock::default(),
        }));
        self.look_again();
        self
    }

    /// Look for the root's files the configuration is a link to: a person links one while a host
    /// runs, so before each thing judged by them.
    pub fn look_again(&self) {
        if let Some(linked) = &self.configuration {
            let found = linked.reserved.now().linked_within(&linked.root);
            *linked
                .found
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(found);
        }
    }

    /// Whether `directory` is the root the configuration is kept in.
    fn is_root(&self, directory: &Path) -> bool {
        self.configuration.as_ref().is_some_and(|linked| {
            match (directory.canonicalize(), linked.root.canonicalize()) {
                (Ok(directory), Ok(root)) => directory == root,
                // One that cannot be told apart is taken for it.
                _ => true,
            }
        })
    }

    fn configuration(&self) -> Arc<Vec<KeptHere>> {
        self.configuration.as_ref().map_or_else(Arc::default, |c| {
            Arc::clone(
                &c.found
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        })
    }

    /// Whether `relative`, a workspace-relative path, is one the configuration is a link to, or
    /// lies within one, as last looked for.
    #[must_use]
    pub fn is_configuration(&self, relative: &str) -> bool {
        let relative = relative.to_lowercase();
        (self.configuration().iter()).any(|kept| within(&relative, &kept.relative.to_lowercase()))
    }

    /// The secret paths, the built-in list until policy files are read.
    #[must_use]
    pub fn secrets(&self) -> &crate::secret_paths::SecretPaths {
        &self.secrets
    }

    /// Replace what policy files add to and exempt from the built-in secret
    /// paths, read again.
    pub fn replace_secrets(&self, added: Vec<String>, exempt: Vec<String>) {
        self.secrets.replace(added, exempt);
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
    /// a directory it lies within matches a glob, or it is an editor's
    /// settings, the fourth fixed kind, which is treated as a classified path
    /// is whatever the policy files say ([`editor_configuration`]), or one the
    /// configuration is a link to ([`Self::is_configuration`]).
    #[must_use]
    pub fn classifies(&self, relative: &str) -> bool {
        classified_by(&self.globs(), relative)
            || editor_configuration(relative).is_some()
            || self.is_configuration(relative)
    }

    /// The classified path a write to `relative` reaches, the shortest: the
    /// one a grant must name, or name a directory it lies within, an
    /// editor's settings among them. `None` when `relative` is not
    /// classified.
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
                    || prefix
                        .rsplit('/')
                        .next()
                        .is_some_and(is_editor_configuration_name)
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
    /// The paths `root`'s policy files classify, read for a root this host
    /// has not opened; where they cannot be read, everything
    /// ([`ClassifiedPaths::everything`]).
    fn classified(&self, root: oath_core::ids::WorkspaceId) -> ClassifiedPaths;

    /// As [`Self::classified`], or why the root's policy files cannot be
    /// read: for a caller that stores, or shows, what it reads of the
    /// folder by them, a scan, a plan or a publish's secret paths, which
    /// refuses rather than read the folder by less than its files say. By
    /// default what [`Self::classified`] says.
    ///
    /// # Errors
    ///
    /// Why the root's classification cannot be had.
    fn classified_or_why(
        &self,
        root: oath_core::ids::WorkspaceId,
    ) -> Result<ClassifiedPaths, String> {
        Ok(self.classified(root))
    }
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
    /// The secret paths the process was granted the read of, among its own
    /// grants, which its sandbox leaves unmasked.
    reading: Vec<String>,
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
            reading: Vec::new(),
        }
    }

    /// The same, a classified path left writable where `broker` says the
    /// process's agent holds standing authority to write it.
    #[must_use]
    pub fn granting(mut self, broker: Arc<dyn CapabilityBroker>) -> Self {
        self.broker = Some(broker);
        self
    }

    /// The same, the secret paths `paths` left unmasked: those the process
    /// was granted `workspace.secret_path_read` over among its own grants.
    /// Every other secret path its workspace holds is masked, whatever its
    /// agent holds standing: a process holds what it names.
    #[must_use]
    pub fn reading(mut self, paths: Vec<String>) -> Self {
        self.reading = paths;
        self
    }

    /// The classification.
    #[must_use]
    pub fn classification(&self) -> &ClassifiedPaths {
        &self.classified
    }

    fn rules(&self, context: &CapabilityContext) -> Rules {
        self.classified.look_again();
        Rules {
            configuration: self.classified.configuration(),
            globs: self.classified.globs(),
            broker: self.broker.clone(),
            context: Some(*context),
            secrets: self.classified.secrets().rules(),
            reading: self.reading.clone(),
            editors: true,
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
    /// The root's files and directories the person's configuration is a link to.
    configuration: Arc<Vec<KeptHere>>,
    broker: Option<Arc<dyn CapabilityBroker>>,
    context: Option<CapabilityContext>,
    /// What makes a path secret: judged at launch alone.
    secrets: Arc<crate::secret_paths::SecretRules>,
    /// The secret paths the process was granted the read of.
    reading: Vec<String>,
    /// Whether an editor's settings are protected, as a classified path is: at
    /// launch and in the walk afterwards; not in a recovery's walk, which
    /// judges by the fixed kinds a spec's places prove alone, since whether the
    /// process's agent held the grant that left one writable is not recorded,
    /// as a classified path's is not.
    editors: bool,
}

impl Rules {
    /// Whether the process was granted the read of `relative` by its own
    /// grants: one names it, or a directory it lies within.
    fn reads(&self, relative: &str) -> bool {
        self.reading.iter().any(|granted| within(relative, granted))
    }

    /// Whether a path the process was granted the read of lies within the
    /// directory `relative`, which is then entered rather than masked whole,
    /// so what was granted stays readable and the rest is masked.
    fn reads_within(&self, relative: &str) -> bool {
        self.reading.iter().any(|granted| within(granted, relative))
    }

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
            launching: None,
            publishing: None,
        })
    }
}

/// Whether the workspace-relative `path` is `directory` or lies within it.
fn within(path: &str, directory: &str) -> bool {
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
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

/// One protected path a launch's walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundPath {
    /// The path relative to the workspace's root, `/`-separated.
    pub relative: String,
    /// What made it protected.
    pub kind: ProtectedPathKind,
    /// What stands there.
    pub file_type: FoundType,
    /// Which file it is: its device and inode.
    identity: (u64, u64),
    /// Whether every component of its path is UTF-8, so a sandbox's spec
    /// can name it.
    named: bool,
    /// How many names the file has, for a secret file: one with more is
    /// looked for under its others too.
    links: u64,
    /// For a `.git/config` holding a credential, the copy without it a
    /// sandbox is shown instead: `None` for every other path, and for one
    /// masked whole.
    redacted: Option<String>,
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
    /// A directory whose path is longer than [`MAX_WALKED_PATH_BYTES`],
    /// which the walk does not enter, so a protected path within it could
    /// not be bound.
    #[error(
        "{0} lies deeper than the {MAX_WALKED_PATH_BYTES} bytes of path a workspace's walk enters"
    )]
    TooDeep(String),
    /// The workspace's root is itself a directory git takes as a
    /// repository, whose configuration a writable sandbox could change.
    #[error(
        "the workspace's root holds HEAD, objects and refs, so git takes it as a repository, which a writable sandbox cannot protect"
    )]
    RootRepository,
    /// The workspace could not be read.
    #[error("the workspace could not be walked: {0}")]
    Io(String),
    /// A toolchain folder's walk passed its bound before it was whole: what it
    /// passed, in the person's terms.
    #[error("{0}")]
    Bounded(String),
}

/// The longest path, relative to a workspace's root, of a directory the
/// walk enters. A directory deeper than this refuses a launch, and one a
/// process made is set aside whole afterwards, as one the walk cannot look
/// inside is ([`ProtectedPathKind::Unreadable`]).
///
/// **Provisional**: it bounds what one entry costs the walk, the path a glob is
/// matched against and the one a found path is recorded by, so a process that
/// nests directories without end cannot hold the host for minutes. 3,072 bytes
/// leaves room under the kernel's 4,096-byte path for the workspace's own
/// folder in front of it, which a sandbox's bind names, and is deeper than any
/// project a person keeps.
pub const MAX_WALKED_PATH_BYTES: usize = 3072;

/// How many directories on its way down one walk keeps open, besides the
/// root's; one let go is opened again through `..` from its child when the
/// walk comes back to it, checked to be the same directory.
///
/// **Provisional**: a handle for each directory still to be entered ran a host
/// at the usual limit of 1,024 descriptors out of them in a directory a
/// thousand wide, and one for each directory on the way would in a chain a
/// thousand deep. Sixteen is deeper than most projects, so the walk rarely
/// opens anything again.
const HELD_DIRECTORIES: usize = 16;

/// How many times a walk afterwards that could not look everywhere is made
/// again at once, before it is left for a later one.
const WALK_ATTEMPTS: usize = 3;

/// How deep, in directories below a `.git`'s or a repository's `modules`,
/// the launch walk looks for the repositories git keeps for submodules, to
/// judge each one's configuration. Past it, `modules` is masked whole.
///
/// **Provisional**: as many as the walk holds descriptors for
/// ([`HELD_DIRECTORIES`]), since this walk holds one for each directory on
/// its way. A submodule's repository is one directory deep for each part
/// of its name and each level of nesting, which no project takes to
/// sixteen.
const MODULES_DEPTH: usize = HELD_DIRECTORIES;

/// How many entries, in all, the launch walk lists below one `modules` to
/// find its repositories. Past it, `modules` is masked whole.
///
/// **Provisional**: a submodule's repository lists a dozen names and its
/// `objects` and `refs` are not entered, so ten thousand is several
/// hundred submodules, far past any project, and bounds the time the walk
/// spends there whatever a `.git` holds.
const MODULES_ENTRIES: usize = 10_000;

/// How many fresh names a path renamed in its own directory is tried under
/// before it is left in place.
const RENAME_ATTEMPTS: usize = 8;

/// Whether `errno` says the host is short of something for now, descriptors
/// or memory, rather than anything about the directory: a walk afterwards
/// that meets it has not looked everywhere, and is made again.
const fn transient(errno: rustix::io::Errno) -> bool {
    matches!(
        errno,
        rustix::io::Errno::MFILE
            | rustix::io::Errno::NFILE
            | rustix::io::Errno::NOMEM
            | rustix::io::Errno::NOBUFS
            | rustix::io::Errno::INTR
            | rustix::io::Errno::AGAIN
    )
}

/// Whether a directory holding `names` is one git takes as a repository
/// without any `.git`: a `HEAD`, with `objects` and `refs`, or a
/// `commondir` naming where those are (git's `is_git_directory`, which a
/// bare repository and a worktree's administrative directory both pass).
/// git runs such a directory's `config`, `core.fsmonitor` and hooks
/// included, when a person types a git command in it.
///
/// Judged by names alone, in any ASCII case as a `.git` is, and whatever
/// each is: git follows a link to `objects`, and a filesystem that folds
/// case finds `head` as `HEAD`. A directory holding these that is not a
/// repository is not one a project keeps.
fn holds_git_directory<'a>(names: impl Iterator<Item = &'a OsStr>) -> bool {
    let (mut head, mut objects, mut refs, mut common) = (false, false, false, false);
    for name in names {
        let Some(name) = name.to_str() else {
            continue;
        };
        head |= name.eq_ignore_ascii_case("HEAD");
        objects |= name.eq_ignore_ascii_case("objects");
        refs |= name.eq_ignore_ascii_case("refs");
        common |= name.eq_ignore_ascii_case("commondir");
    }
    head && ((objects && refs) || common)
}

/// One directory on the walk's way down.
struct Frame {
    /// Its handle: held for the root and the deepest
    /// [`HELD_DIRECTORIES`] on the way, `None` for one let go.
    fd: Option<OwnedFd>,
    /// Which directory it is, checked when it is opened again.
    identity: (u64, u64),
    /// Its name in its parent, empty for the root.
    name: OsString,
    /// The length of the walk's path at its parent.
    parent_len: usize,
    /// Its subdirectories still to be entered, each with whether it lies
    /// within a classified directory the process may write, and whether
    /// within one bound read-only already.
    pending: Vec<(OsString, bool, bool)>,
    /// Whether it lies within a classified directory the process may write.
    within: bool,
    /// Whether it lies within a protected directory bound read-only whole,
    /// entered at launch only to find the secret paths it holds, which a
    /// read-only binding leaves readable.
    bound: bool,
    /// Whether every component of its path is UTF-8.
    named: bool,
}

/// A socket or a FIFO a launch's walk found, by its path relative to the
/// root, with whether every component of the path is UTF-8, so a spec can
/// name it.
type Channel = (String, bool);

/// What a launch's walk found: its protected and secret paths, its
/// channels, and, for a toolchain folder's, each directory it listed by its
/// change time.
type LaunchPaths = (Vec<FoundPath>, Vec<Channel>, Vec<DirectoryStamp>);

/// What a walk afterwards does with each protected path it finds: moves it
/// aside, at once, from the handle of the directory holding it.
struct Mover<'a> {
    /// What the launch bound, by place.
    bound: HashMap<&'a str, &'a Bound>,
    /// The directories it bound for the person's configuration.
    kept: &'a [Kept],
    quarantine: &'a Quarantine,
    process_id: ProcessId,
    /// The walk's number, asked for only once something is to be moved.
    number: &'a mut dyn FnMut() -> u32,
    /// The walk's own directory in the quarantine: not yet made, made, or
    /// not to be had.
    walk_root: Option<Option<OwnedFd>>,
    /// The directory in the quarantine for the walk's directory at this
    /// depth, always one on the walk's way down.
    dest: Option<(OwnedFd, usize)>,
    /// What was found, and what became of each.
    found: Vec<ProtectedPathFound>,
}

/// One walk of a workspace: at launch it finds what to bind, and refuses
/// the sandbox for anything it cannot judge; afterwards it moves what it
/// finds aside as it goes, and, for anything it cannot judge, goes on and
/// says it did not look everywhere.
struct Walk<'a> {
    rules: &'a Rules,
    me: u32,
    /// The current directory's path, relative to the root, `/`-separated,
    /// a name that is not UTF-8 shown with its bytes replaced.
    path: String,
    frames: Vec<Frame>,
    /// At launch: what was found.
    found: Vec<FoundPath>,
    /// Afterwards: what to do with what is found.
    mover: Option<Mover<'a>>,
    /// The directories whose owner's read and search, or write, the walk
    /// gave back.
    restored: Vec<String>,
    /// Afterwards: whether something could not be looked at or moved.
    incomplete: bool,
    /// Whether the workspace is mounted writable, so its protected paths are
    /// found; a read-only mount's walk finds its secret paths alone. Always for
    /// a walk afterwards, which only a writable mount's process has.
    writable: bool,
    /// For a walk at launch that looks for a secret file's other names:
    /// the files, by device and inode, whose every name is masked. Nothing
    /// else is judged.
    aliases: Option<std::collections::HashSet<(u64, u64)>>,
    /// Which paths are secret, the directories on the walk's way judged
    /// once each.
    judge: crate::secret_paths::SecretJudge,
    /// At launch: each socket and FIFO found, to be masked, by path, with
    /// whether a spec can name it.
    channels: Vec<Channel>,
    /// For a toolchain folder's walk alone: its bound, and each directory
    /// it listed, by its change time. `None` for every workspace's walk, which
    /// no bound stops.
    budget: Option<Budget>,
    /// The names on the way to the one path asked of: in each directory on it,
    /// nothing else is judged. Empty for a walk of everything.
    narrow: Vec<OsString>,
    /// Whether that path is not entered.
    shallow: bool,
}

/// What a toolchain folder's walk may still cost, and what it has listed.
struct Budget {
    /// The entries it may still list.
    left: u64,
    /// When it must be done.
    deadline: std::time::Instant,
    /// Its bounds, for the refusal's words.
    bounds: crate::isolation::walk::Bounds,
    /// Each directory listed, in the order listed.
    stamps: Vec<DirectoryStamp>,
}

/// One directory a toolchain folder's walk listed, by its path relative to
/// the folder and what its change time was: an entry made, removed or
/// renamed in it changes it, so a kept walk whose every directory still
/// has its stamp holds for the folder as it is now (**Provisional**).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryStamp {
    /// Its path relative to the folder, empty for the folder itself.
    pub relative: PathBuf,
    /// Its device and inode.
    pub identity: (u64, u64),
    /// Its change time, seconds and nanoseconds.
    pub changed: (i64, i64),
}

impl DirectoryStamp {
    #[allow(clippy::useless_conversion)]
    pub(crate) fn of(relative: PathBuf, stat: &rustix::fs::Stat) -> Self {
        Self {
            relative,
            identity: identity(stat),
            changed: (
                i64::from(stat.st_ctime),
                i64::try_from(stat.st_ctime_nsec).unwrap_or(i64::MAX),
            ),
        }
    }

    /// Whether the directory at `relative` in `root` is still this one,
    /// with this change time, judged without following a link at its end.
    #[must_use]
    pub fn holds_under(&self, root: &Path) -> bool {
        let path = if self.relative.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(&self.relative)
        };
        rustix::fs::lstat(&path).is_ok_and(|stat| {
            FileType::from_raw_mode(stat.st_mode) == FileType::Directory
                && Self::of(self.relative.clone(), &stat) == *self
        })
    }
}

impl Budget {
    fn new(bounds: crate::isolation::walk::Bounds) -> Self {
        Self {
            left: bounds.entries,
            deadline: std::time::Instant::now() + bounds.time,
            bounds,
            stamps: Vec::new(),
        }
    }

    /// Charge one directory's listing of `entries`, stamping it, or refuse
    /// once the walk passes its bound.
    fn charge(
        &mut self,
        relative: PathBuf,
        fd: &OwnedFd,
        entries: usize,
    ) -> Result<(), WalkRefusal> {
        let stat = rustix::fs::fstat(fd)
            .map_err(|e| WalkRefusal::Io(std::io::Error::from(e).to_string()))?;
        self.stamps.push(DirectoryStamp::of(relative, &stat));
        let entries = u64::try_from(entries).unwrap_or(u64::MAX);
        if entries > self.left {
            return Err(WalkRefusal::Bounded(format!(
                "it holds more than {} entries, the most a toolchain folder's walk lists; \
                 declare the folders within it a sandbox needs instead",
                self.bounds.entries
            )));
        }
        self.left -= entries;
        if std::time::Instant::now() >= self.deadline {
            return Err(WalkRefusal::Bounded(format!(
                "its walk took longer than {} seconds, the most a toolchain folder's walk \
                 takes; declare the folders within it a sandbox needs instead",
                self.bounds.time.as_secs()
            )));
        }
        Ok(())
    }
}

impl<'a> Walk<'a> {
    fn launching(&self) -> bool {
        self.mover.is_none()
    }

    /// Whether this walk finds secret paths: at launch, and not when it
    /// looks for a secret file's other names. A walk afterwards never does: a
    /// secret path a process made it could read.
    fn judges_secrets(&self) -> bool {
        self.launching() && self.aliases.is_none()
    }

    /// At launch, refuse; afterwards, log it and go on, the walk not
    /// complete.
    fn fail(&mut self, refusal: WalkRefusal) -> Result<(), WalkRefusal> {
        if self.launching() {
            return Err(refusal);
        }
        tracing::warn!(%refusal, "a workspace's walk for protected paths could not look everywhere");
        self.incomplete = true;
        Ok(())
    }

    fn shown_path(&self) -> String {
        if self.path.is_empty() {
            ".".to_owned()
        } else {
            self.path.clone()
        }
    }

    /// Add `name` to the walk's path, returning the length to cut it back
    /// to.
    fn push_name(&mut self, name: &OsStr) -> usize {
        let len = self.path.len();
        if !self.path.is_empty() {
            self.path.push('/');
        }
        self.path.push_str(&name.to_string_lossy());
        len
    }

    fn run(&mut self, root: &Path) -> Result<(), WalkRefusal> {
        let io = |e: rustix::io::Errno| WalkRefusal::Io(std::io::Error::from(e).to_string());
        let top = if self.launching() {
            rustix::fs::open(root, DIRECTORY, Mode::empty()).map_err(io)?
        } else {
            let handle = match rustix::fs::open(root, HANDLE, Mode::empty()) {
                Ok(handle) => handle,
                // A folder gone holds nothing to set aside.
                Err(rustix::io::Errno::NOENT) => return Ok(()),
                Err(errno) => return Err(io(errno)),
            };
            match searchable(&handle, self.me) {
                Searchable::Open(top, changed) => {
                    if changed {
                        self.restored.push(".".to_owned());
                    }
                    top
                }
                // The root cannot be set aside: the walk fails, and is
                // logged.
                Searchable::Unrestorable(errno)
                | Searchable::Refused(errno)
                | Searchable::Short(errno) => return Err(io(errno)),
            }
        };
        let identity = identity(&rustix::fs::fstat(&top).map_err(io)?);
        self.frames.push(Frame {
            fd: Some(top),
            identity,
            name: OsString::new(),
            parent_len: 0,
            pending: Vec::new(),
            within: false,
            bound: false,
            named: true,
        });
        self.list()?;
        while let Some(top) = self.frames.last_mut() {
            match top.pending.pop() {
                Some((name, within, bound)) => self.descend(&name, within, bound)?,
                None => self.ascend()?,
            }
        }
        Ok(())
    }

    /// List the directory on top and judge each entry: a protected path
    /// found, a directory to enter later, or nothing. A directory git takes
    /// as a repository is itself found, and nothing in it judged.
    fn list(&mut self) -> Result<(), WalkRefusal> {
        let at_root = self.frames.len() == 1;
        let only = self.narrow.get(self.frames.len() - 1).cloned();
        let listed = {
            let top = self.frames.last().expect("a directory on top");
            let fd = top.fd.as_ref().expect("the top directory is held");
            match &only {
                Some(only) => entries_named(fd, only),
                None => read_entries(fd),
            }
        };
        let entries = match listed {
            Ok(entries) => entries,
            Err(errno) => {
                let refusal = WalkRefusal::Io(format!(
                    "{}: {}",
                    self.shown_path(),
                    std::io::Error::from(errno)
                ));
                return self.fail(refusal);
            }
        };
        // A toolchain folder's walk is bounded, each directory it lists
        // stamped.
        if let Some(budget) = &mut self.budget {
            let relative: PathBuf = self
                .frames
                .iter()
                .skip(1)
                .map(|f| f.name.as_os_str())
                .collect();
            let top = self.frames.last().expect("a directory on top");
            let fd = top.fd.as_ref().expect("the top directory is held");
            budget.charge(relative, fd, entries.len())?;
        }
        // Only a writable mount's, outside a directory bound read-only
        // already, is protected.
        let protects = self.writable && !self.frames.last().is_some_and(|f| f.bound);
        if protects && holds_git_directory(entries.iter().map(|(name, _)| name.as_os_str())) {
            if at_root {
                if self.launching() {
                    return Err(WalkRefusal::RootRepository);
                }
                // Afterwards the root cannot be moved: its `HEAD`, without
                // which git takes it for no repository, is.
                if let Some((head, _)) = entries.iter().find(|(name, _)| {
                    name.to_str()
                        .is_some_and(|name| name.eq_ignore_ascii_case("HEAD"))
                }) {
                    let head = head.clone();
                    let len = self.push_name(&head);
                    self.judge_found(&head, ProtectedPathKind::Git)?;
                    self.path.truncate(len);
                }
            } else {
                // Found whole from its parent, as a `.git` is, and not
                // entered; at launch, git's own sockets in it masked, as in
                // a `.git`, and its configuration and its submodules' judged
                // for a credential, as a `.git`'s are.
                if self.judges_secrets() {
                    self.git_sockets_on_top()?;
                    self.repository_on_top(true)?;
                }
                let frame = self.frames.pop().expect("a directory on top");
                self.leave(&frame);
                let len = self.push_name(&frame.name);
                self.found_at(
                    &frame.name,
                    ProtectedPathKind::Git,
                    FoundType::Directory,
                    frame.identity,
                )?;
                self.path.truncate(len);
                return Ok(());
            }
        }
        // A directory git takes as a repository that is entered, under a
        // read-only mount or within a directory bound read-only already: its
        // configuration judged for a credential, as a `.git`'s is; its
        // submodules' repositories are met as the walk enters them.
        if !protects
            && self.judges_secrets()
            && holds_git_directory(entries.iter().map(|(name, _)| name.as_os_str()))
        {
            self.repository_on_top(false)?;
        }
        let last = self.shallow && self.frames.len() == self.narrow.len();
        for (name, listed) in entries {
            if only.as_ref().is_none_or(|only| *only == name) {
                self.entry(name, listed)?;
            }
        }
        // Judged itself, and what lies in it not asked of.
        if last && let Some(top) = self.frames.last_mut() {
            top.pending.clear();
        }
        Ok(())
    }

    /// Judge one entry of the directory on top.
    fn entry(&mut self, name: OsString, listed: FileType) -> Result<(), WalkRefusal> {
        let at_root = self.frames.len() == 1;
        let text = name.to_str();
        let git = text.is_some_and(is_git_name);
        let oath = text.is_some_and(is_oath_name);
        // At launch, under either mount, a socket or a FIFO is masked,
        // whatever else it is: a read-only binding leaves it connectable.
        if self.judges_secrets() {
            let len = self.push_name(&name);
            let result = self.judge_channel(&name, listed);
            self.path.truncate(len);
            result?;
        }
        if (git || oath) && at_root {
            // The root's own, which the backend binds whatever is there; at
            // launch, its configuration judged for a credential and git's
            // own sockets in it masked.
            if git && self.judges_secrets() {
                let len = self.push_name(&name);
                let result = self
                    .git_config(&name)
                    .and_then(|()| self.git_sockets(&name));
                self.path.truncate(len);
                result?;
            }
            return Ok(());
        }
        let len = self.push_name(&name);
        let result = self.judge_entry(name, listed, git, oath);
        self.path.truncate(len);
        result
    }

    /// Judge `name`, an entry of the directory on top, at the walk's path.
    fn judge_entry(
        &mut self,
        name: OsString,
        listed: FileType,
        git: bool,
        oath: bool,
    ) -> Result<(), WalkRefusal> {
        if self.aliases.is_some() {
            return self.judge_alias(name, listed, git || oath);
        }
        let (within, bound) = self
            .frames
            .last()
            .map(|f| (f.within, f.bound))
            .expect("a directory on top");
        let protects = self.writable && !bound;
        if git || oath {
            // Never entered. A writable mount's is bound read-only; at
            // launch a `.git`'s configuration is judged for a credential,
            // whatever the mount.
            if protects {
                let kind = if git {
                    ProtectedPathKind::Git
                } else {
                    ProtectedPathKind::PolicyConfiguration
                };
                self.judge_found(&name, kind)?;
            }
            if git && self.judges_secrets() {
                self.git_config(&name)?;
                self.git_sockets(&name)?;
            }
            return Ok(());
        }
        // A secret path the process was not granted the read of is masked,
        // judged first, since a mask hides what a read-only binding shows;
        // a directory holding one it was granted is entered instead, so
        // what was granted stays readable and the rest is masked.
        if self.judges_secrets()
            && self.judge.is_secret(&self.path)
            && !self.rules.reads(&self.path)
        {
            if !(self.is_directory(&name, listed) && self.rules.reads_within(&self.path)) {
                return self.judge_secret(&name);
            }
            self.pend(name, within, bound);
            return Ok(());
        }
        let mut child_within = within;
        // An editor's settings, the fourth fixed kind, treated as a
        // classified path is.
        let editor = protects
            && self.rules.editors
            && name.to_str().is_some_and(is_editor_configuration_name);
        // A file of the person's configuration, which no grant opens. At launch
        // the directory it lies in is bound, not it (`keep_configuration`).
        let configuration = protects
            && !self.launching()
            && self
                .rules
                .configuration
                .iter()
                .any(|kept| kept.relative == self.path);
        let classified = protects
            && (within
                || editor
                || configuration
                || self
                    .rules
                    .globs
                    .iter()
                    .any(|g| crate::capability::glob::matches(g, &self.path)));
        let kind = if classified {
            // Classified: it or a directory it lies within matches, each
            // directory on the way judged on its own way down.
            if configuration {
                Some(ProtectedPathKind::PersonConfiguration)
            } else if self.rules.granted(&self.path) {
                child_within = true;
                None
            } else if editor {
                Some(ProtectedPathKind::EditorConfiguration)
            } else {
                Some(ProtectedPathKind::Classified)
            }
        } else {
            None
        };
        let directory = self.is_directory(&name, listed);
        match kind {
            Some(kind) => {
                self.judge_found(&name, kind)?;
                // Bound read-only whole, and entered at launch for the
                // secret paths within it, which the binding leaves readable.
                if directory && self.judges_secrets() {
                    self.pend(name, false, true);
                }
                Ok(())
            }
            None => {
                if directory {
                    self.pend(name, child_within, bound);
                }
                Ok(())
            }
        }
    }

    /// Whether `name`, in the directory on top, is a directory, judged by
    /// the type its listing gave or, where it gave none, on the directory's
    /// handle without following a link.
    fn is_directory(&self, name: &OsStr, listed: FileType) -> bool {
        match listed {
            FileType::Directory => true,
            FileType::Unknown => {
                let fd = self.frames.last().and_then(|f| f.fd.as_ref());
                fd.is_some_and(|fd| {
                    rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|stat| {
                        FileType::from_raw_mode(stat.st_mode) == FileType::Directory
                    })
                })
            }
            _ => false,
        }
    }

    /// Enter the subdirectory `name` of the directory on top later.
    fn pend(&mut self, name: OsString, within: bool, bound: bool) {
        self.frames
            .last_mut()
            .expect("a directory on top")
            .pending
            .push((name, within, bound));
    }

    /// For a walk looking for a secret file's other names: `name` found
    /// when it is a regular file one of them is, and entered when it is a
    /// directory but a `.git` or a `.oath`.
    fn judge_alias(
        &mut self,
        name: OsString,
        listed: FileType,
        protected: bool,
    ) -> Result<(), WalkRefusal> {
        if protected {
            return Ok(());
        }
        if self.is_directory(&name, listed) {
            self.pend(name, false, false);
            return Ok(());
        }
        if !matches!(listed, FileType::RegularFile | FileType::Unknown) {
            return Ok(());
        }
        let stat = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::statat(fd, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
        };
        match stat {
            Ok(stat)
                if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                    && self
                        .aliases
                        .as_ref()
                        .is_some_and(|aliases| aliases.contains(&identity(&stat))) =>
            {
                #[allow(clippy::useless_conversion)]
                let links = u64::from(stat.st_nlink);
                self.found_secret(&name, FoundType::File, identity(&stat), links, None)
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(errno) => {
                let refusal = WalkRefusal::Io(format!(
                    "{}: {}",
                    self.shown_path(),
                    std::io::Error::from(errno)
                ));
                self.fail(refusal)
            }
        }
    }

    /// A secret path, `name` in the directory on top: masked when it is a
    /// regular file or a directory. A link is not: inside the sandbox it
    /// reaches what it reaches in the workspace, judged at its own path, or
    /// nothing; and a socket or a FIFO is a channel, masked as one already
    /// ([`Self::judge_channel`]).
    fn judge_secret(&mut self, name: &OsStr) -> Result<(), WalkRefusal> {
        let stat = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)
        };
        match stat {
            Ok(stat) => {
                let file_type = found_type(FileType::from_raw_mode(stat.st_mode));
                if !matches!(file_type, FoundType::File | FoundType::Directory) {
                    return Ok(());
                }
                #[allow(clippy::useless_conversion)]
                let links = u64::from(stat.st_nlink);
                self.found_secret(name, file_type, identity(&stat), links, None)
            }
            // Gone under the walk: nothing to mask.
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(errno) => {
                let refusal = WalkRefusal::Io(format!(
                    "{}: {}",
                    self.shown_path(),
                    std::io::Error::from(errno)
                ));
                self.fail(refusal)
            }
        }
    }

    /// `name` in the directory on top, at the walk's path, is a secret path
    /// to mask; `redacted`, for a `.git/config` holding a credential, what
    /// is shown in its place, and otherwise it is masked whole.
    fn found_secret(
        &mut self,
        name: &OsStr,
        file_type: FoundType,
        identity: (u64, u64),
        links: u64,
        redacted: Option<String>,
    ) -> Result<(), WalkRefusal> {
        let named = self.frames.last().is_some_and(|f| f.named) && name.to_str().is_some();
        self.found.push(FoundPath {
            relative: self.path.clone(),
            kind: ProtectedPathKind::Secret,
            file_type,
            identity,
            named,
            links,
            redacted,
        });
        // Masks count toward the bound with the paths bound read-only.
        if self.found.len() + self.channels.len() > MAX_BOUND_PATHS {
            return Err(WalkRefusal::TooMany);
        }
        Ok(())
    }

    /// At launch, `name` in the directory on top, at the walk's path: a
    /// socket or a FIFO, by the type its listing gave or, where it gave
    /// none, on the directory's handle without following a link, is a
    /// channel to mask. Anything else is judged as before.
    fn judge_channel(&mut self, name: &OsStr, listed: FileType) -> Result<(), WalkRefusal> {
        let channel = match listed {
            FileType::Socket | FileType::Fifo => true,
            FileType::Unknown => {
                let stat = {
                    let fd = self
                        .frames
                        .last()
                        .and_then(|f| f.fd.as_ref())
                        .expect("the top directory is held");
                    rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)
                };
                stat.is_ok_and(|stat| {
                    matches!(
                        FileType::from_raw_mode(stat.st_mode),
                        FileType::Socket | FileType::Fifo
                    )
                })
            }
            _ => false,
        };
        if channel {
            self.found_channel(name.to_str().is_some())?;
        }
        Ok(())
    }

    /// The walk's path is a socket or a FIFO to mask, its last name UTF-8
    /// when `named` is.
    fn found_channel(&mut self, named: bool) -> Result<(), WalkRefusal> {
        let named = self.frames.last().is_some_and(|f| f.named) && named;
        self.channels.push((self.path.clone(), named));
        // Masks count toward the bound with the paths bound read-only.
        if self.found.len() + self.channels.len() > MAX_BOUND_PATHS {
            return Err(WalkRefusal::TooMany);
        }
        Ok(())
    }

    /// At launch, the `.git` named `name` in the directory on top, at the
    /// walk's path: when it is a directory, each of git's own socket names
    /// in it ([`GIT_SOCKET_NAMES`]) that stands there as a socket or a FIFO,
    /// judged on the directory's handle, never following a link, is a
    /// channel to mask; nothing else in it is looked at.
    fn git_sockets(&mut self, name: &OsStr) -> Result<(), WalkRefusal> {
        let opened = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::openat(fd, name, DIRECTORY, Mode::empty())
        };
        // A git file, a link or nothing: no sockets of its own here.
        let Ok(git) = opened else {
            return Ok(());
        };
        let named = name.to_str().is_some();
        self.channels_in(&git, named)
    }

    /// At launch, the directory on top, one git takes as a repository
    /// without a `.git`: each of git's own socket names in it, as in a
    /// `.git`.
    fn git_sockets_on_top(&mut self) -> Result<(), WalkRefusal> {
        let duplicate = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::openat(fd, c".", DIRECTORY, Mode::empty())
        };
        let Ok(dir) = duplicate else {
            return Ok(());
        };
        self.channels_in(&dir, true)
    }

    /// Each of git's own socket names in `dir`, the directory at the walk's
    /// path, that is a socket or a FIFO, found as a channel there.
    fn channels_in(&mut self, dir: &OwnedFd, named: bool) -> Result<(), WalkRefusal> {
        for socket in GIT_SOCKET_NAMES {
            let channel =
                rustix::fs::statat(dir, *socket, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|stat| {
                    matches!(
                        FileType::from_raw_mode(stat.st_mode),
                        FileType::Socket | FileType::Fifo
                    )
                });
            if channel {
                let len = self.push_name(OsStr::new(socket));
                let result = self.found_channel(named);
                self.path.truncate(len);
                result?;
            }
        }
        Ok(())
    }

    /// At launch, the `.git` named `name` in the directory on top, at the
    /// walk's path: when it is a directory, its configuration judged for a
    /// credential ([`Self::configuration_in`]), and each repository git
    /// keeps within it for a submodule ([`Self::modules_in`]), into whose
    /// configuration git writes a superproject's credential when the
    /// submodule's URL is relative to it.
    fn git_config(&mut self, name: &OsStr) -> Result<(), WalkRefusal> {
        let opened = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::openat(fd, name, DIRECTORY, Mode::empty())
        };
        // A git file, a link or nothing: no configuration of its own here.
        let Ok(git) = opened else {
            return Ok(());
        };
        self.configuration_in(&git)?;
        self.modules_in(&git)
    }

    /// At launch, the directory on top, one git takes as a repository
    /// without a `.git`: its configuration judged for a credential, as a
    /// `.git`'s is, and, when `modules` is, its submodules' repositories. Its
    /// configuration is left to the entries' own judgment where a secret glob
    /// names it, which masks it whole.
    fn repository_on_top(&mut self, modules: bool) -> Result<(), WalkRefusal> {
        let duplicate = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::openat(fd, c".", DIRECTORY, Mode::empty())
        };
        let Ok(dir) = duplicate else {
            return Ok(());
        };
        let config = if self.path.is_empty() {
            "config".to_owned()
        } else {
            format!("{}/config", self.path)
        };
        if modules || !self.judge.is_secret(&config) {
            self.configuration_in(&dir)?;
        }
        if modules {
            self.modules_in(&dir)?;
        }
        Ok(())
    }

    /// At launch, the `modules` directory of the `.git` or repository held
    /// as `git`, at the walk's path: each repository git keeps there for a
    /// submodule, at any depth, since a submodule's name may hold a `/` and
    /// a submodule's own are kept in its repository's `modules`, has its
    /// configuration judged as a `.git`'s is. Walked through handles that
    /// follow no link, at most [`MODULES_DEPTH`] directories deep and
    /// [`MODULES_ENTRIES`] entries listed, a repository's own directories
    /// but `modules` never entered. Past a bound, or where a directory in
    /// it cannot be read or its name is not UTF-8, `modules` is masked
    /// whole: a credential in it cannot be ruled out.
    fn modules_in(&mut self, git: &OwnedFd) -> Result<(), WalkRefusal> {
        let name = OsStr::new("modules");
        let modules = match rustix::fs::openat(git, name, DIRECTORY, Mode::empty()) {
            Ok(modules) => Some(modules),
            // None, a link or no directory: nothing git keeps there.
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Ok(());
            }
            Err(_) => None,
        };
        let len = self.push_name(name);
        let before = self.found.len();
        let mut left = MODULES_ENTRIES;
        let judged = match &modules {
            Some(modules) => self.repositories_in(modules, 0, &mut left),
            None => Ok(false),
        };
        let result = match judged {
            Ok(true) => Ok(()),
            Ok(false) => {
                // Masked whole, and nothing within it apart.
                self.found.truncate(before);
                let stat = match &modules {
                    Some(modules) => rustix::fs::fstat(modules),
                    None => rustix::fs::statat(git, name, AtFlags::SYMLINK_NOFOLLOW),
                };
                let identity = stat.map_or((0, 0), |stat| identity(&stat));
                self.found_secret(name, FoundType::Directory, identity, 1, None)
            }
            Err(refusal) => Err(refusal),
        };
        self.path.truncate(len);
        result
    }

    /// The repositories in `dir`, at the walk's path, `depth` directories
    /// below a `modules`, `left` the entries still to list: `false` past a
    /// bound or where one cannot be judged ([`Self::modules_in`]).
    fn repositories_in(
        &mut self,
        dir: &OwnedFd,
        depth: usize,
        left: &mut usize,
    ) -> Result<bool, WalkRefusal> {
        if depth > MODULES_DEPTH || self.path.len() > MAX_WALKED_PATH_BYTES {
            return Ok(false);
        }
        let Some(entries) = read_entries_within(dir, left) else {
            return Ok(false);
        };
        if holds_git_directory(entries.iter().map(|(name, _)| name.as_os_str())) {
            self.configuration_in(dir)?;
            let name = OsStr::new("modules");
            return match rustix::fs::openat(dir, name, DIRECTORY, Mode::empty()) {
                Ok(modules) => {
                    let len = self.push_name(name);
                    let judged = self.repositories_in(&modules, depth + 1, left);
                    self.path.truncate(len);
                    judged
                }
                Err(
                    rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR,
                ) => Ok(true),
                Err(_) => Ok(false),
            };
        }
        for (name, listed) in entries {
            let directory = match listed {
                FileType::Directory => true,
                FileType::Unknown => rustix::fs::statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory),
                _ => false,
            };
            if !directory {
                continue;
            }
            if name.to_str().is_none() {
                return Ok(false);
            }
            let child = match rustix::fs::openat(dir, &name, DIRECTORY, Mode::empty()) {
                Ok(child) => child,
                Err(
                    rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR,
                ) => continue,
                Err(_) => return Ok(false),
            };
            let len = self.push_name(&name);
            let judged = self.repositories_in(&child, depth + 1, left);
            self.path.truncate(len);
            if !judged? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// At launch, the directory held as `dir`, at the walk's path, a `.git`
    /// or one git takes as a repository: when it holds a `config` that is a
    /// regular file, that file read through handles, never following a
    /// link and never blocking, bounded, and judged for a credential
    /// ([`crate::secret_paths::judge_git_config`]). One that holds one is
    /// shown to the sandbox as a copy without it, or masked whole when no
    /// copy can be made or it cannot be read.
    fn configuration_in(&mut self, git: &OwnedFd) -> Result<(), WalkRefusal> {
        use crate::secret_paths::{GitConfig, MAX_GIT_CONFIG_BYTES, judge_git_config};
        use std::io::Read as _;
        let config = match rustix::fs::openat(git, c"config", CONFIG, Mode::empty()) {
            Ok(config) => Some(config),
            // None, or a link, which reaches a file judged at its own path.
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP) => return Ok(()),
            Err(_) => None,
        };
        let judged = config.and_then(|config| {
            let stat = rustix::fs::fstat(&config).ok()?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                // A FIFO or a socket: a channel, masked as one.
                return Some((identity(&stat), 1, GitConfig::Clean));
            }
            let mut bytes = Vec::new();
            std::fs::File::from(config)
                .take(MAX_GIT_CONFIG_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            #[allow(clippy::useless_conversion)]
            let links = u64::from(stat.st_nlink);
            Some((identity(&stat), links, judge_git_config(&bytes)))
        });
        // One that cannot be read is masked whole: a credential in it
        // cannot be ruled out.
        let (identity, links, judged) = judged.unwrap_or(((0, 0), 1, GitConfig::Masked));
        let redacted = match judged {
            GitConfig::Clean => return Ok(()),
            GitConfig::Redacted(copy) => Some(copy),
            GitConfig::Masked => None,
        };
        let config = OsStr::new("config");
        let len = self.push_name(config);
        let result = self.found_secret(config, FoundType::File, identity, links, redacted);
        self.path.truncate(len);
        result
    }

    /// A protected path, `name` in the directory on top: what stands there,
    /// then found.
    fn judge_found(&mut self, name: &OsStr, kind: ProtectedPathKind) -> Result<(), WalkRefusal> {
        let stat = {
            let fd = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)
        };
        match stat {
            Ok(stat) => self.found_at(
                name,
                kind,
                found_type(FileType::from_raw_mode(stat.st_mode)),
                identity(&stat),
            ),
            // Gone under the walk: nothing to bind, or to move.
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(errno) => {
                let refusal = WalkRefusal::Io(format!(
                    "{}: {}",
                    self.shown_path(),
                    std::io::Error::from(errno)
                ));
                self.fail(refusal)
            }
        }
    }

    /// `name` in the directory on top, at the walk's path, is protected: at
    /// launch, to be bound; afterwards, moved aside unless it is what the
    /// launch bound there.
    fn found_at(
        &mut self,
        name: &OsStr,
        kind: ProtectedPathKind,
        file_type: FoundType,
        identity: (u64, u64),
    ) -> Result<(), WalkRefusal> {
        let named = self.frames.last().is_some_and(|f| f.named) && name.to_str().is_some();
        let Some(mover) = self.mover.as_ref() else {
            self.found.push(FoundPath {
                relative: self.path.clone(),
                kind,
                file_type,
                identity,
                named,
                links: 1,
                redacted: None,
            });
            // Past the bound nothing more is needed to refuse.
            if self.found.len() + self.channels.len() > MAX_BOUND_PATHS {
                return Err(WalkRefusal::TooMany);
            }
            return Ok(());
        };
        let whose = if kind == ProtectedPathKind::PersonConfiguration {
            let directory = parent_of(&self.path);
            let here = self.frames.last().map(|f| f.identity);
            mover.kept.iter().any(|kept| {
                (kept.relative == directory && Some(kept.identity) == here)
                    || (kept.relative == self.path && kept.identity == identity)
            })
        } else {
            mover
                .bound
                .get(self.path.as_str())
                .is_some_and(|bound| bound.identity.is_none_or(|known| known == identity))
        };
        if whose {
            return Ok(());
        }
        // The fault matrix's host killed during a walk afterwards: something
        // found, nothing yet moved.
        oath_core::failpoint!("protected.quarantining");
        #[cfg(test)]
        tests::BEFORE_MOVE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
        if let Some(outcome) = self.move_aside(name, file_type) {
            if outcome == QuarantineOutcome::LeftInPlace {
                tracing::error!(path = %self.path,
                    "a protected path a process created could not be set aside and is left in place; a later walk tries again");
                self.incomplete = true;
            }
            let path = self.path.clone();
            if let Some(mover) = self.mover.as_mut() {
                mover.found.push(ProtectedPathFound {
                    path,
                    kind,
                    outcome,
                });
            }
        }
        Ok(())
    }

    /// Enter the subdirectory `name` of the directory on top.
    fn descend(&mut self, name: &OsStr, within: bool, bound: bool) -> Result<(), WalkRefusal> {
        let len = self.push_name(name);
        let result = self.open_and_list(name, within, bound, len);
        if self
            .frames
            .last()
            .is_none_or(|f| f.parent_len != len || f.name != name)
        {
            // Not entered: back to the parent's path.
            self.path.truncate(len);
        }
        result
    }

    fn open_and_list(
        &mut self,
        name: &OsStr,
        within: bool,
        bound: bool,
        len: usize,
    ) -> Result<(), WalkRefusal> {
        if self.path.len() > MAX_WALKED_PATH_BYTES {
            if self.launching() {
                return Err(WalkRefusal::TooDeep(self.path.clone()));
            }
            tracing::warn!(path = %self.path,
                "a directory in a workspace lies deeper than the walk enters; setting it aside whole");
            return self.judge_found(name, ProtectedPathKind::Unreadable);
        }
        let opened = {
            let parent = self
                .frames
                .last()
                .and_then(|f| f.fd.as_ref())
                .expect("the top directory is held");
            if self.mover.is_none() {
                Opened::from_launch(parent, name, self.me)
            } else {
                Opened::from_handle(parent, name, self.me)
            }
        };
        let fd = match opened {
            Opened::Dir(fd, changed) => {
                if changed {
                    tracing::warn!(path = %self.path,
                        "a directory in a workspace was made unreadable; its owner's read and search were given back");
                    self.restored.push(self.path.clone());
                }
                fd
            }
            Opened::Gone => return Ok(()),
            Opened::OthersUnreadable(errno) => {
                tracing::warn!(path = %self.path, %errno,
                    "a directory in a workspace another user owns could not be read for protected paths");
                return Ok(());
            }
            // A read-only mount's process cannot give it its mode back
            // either, so it reads nothing in it; a writable one's could.
            Opened::OwnUnreadable if !self.writable => {
                tracing::warn!(path = %self.path,
                    "a directory in a read-only workspace cannot be read, nor by its process");
                return Ok(());
            }
            Opened::OwnUnreadable => {
                return Err(WalkRefusal::Unreadable(self.path.clone()));
            }
            Opened::Changed => {
                let refusal = WalkRefusal::Changed(self.path.clone());
                return self.fail(refusal);
            }
            Opened::Unrestorable(errno, identity) => {
                tracing::warn!(path = %self.path, %errno,
                    "a directory in a workspace was made unreadable and its mode could not be given back; setting it aside whole");
                return self.found_at(
                    name,
                    ProtectedPathKind::Unreadable,
                    FoundType::Directory,
                    identity,
                );
            }
            Opened::Failed(errno) => {
                let refusal =
                    WalkRefusal::Io(format!("{}: {}", self.path, std::io::Error::from(errno)));
                return self.fail(refusal);
            }
        };
        let identity = match rustix::fs::fstat(&fd) {
            Ok(stat) => identity(&stat),
            Err(errno) => {
                let refusal = WalkRefusal::Io(std::io::Error::from(errno).to_string());
                return self.fail(refusal);
            }
        };
        let named = self.frames.last().is_some_and(|f| f.named) && name.to_str().is_some();
        self.frames.push(Frame {
            fd: Some(fd),
            identity,
            name: name.to_owned(),
            parent_len: len,
            pending: Vec::new(),
            within,
            bound,
            named,
        });
        // Only the deepest are held, and the root.
        let depth = self.frames.len() - 1;
        if depth > HELD_DIRECTORIES {
            self.frames[depth - HELD_DIRECTORIES].fd = None;
        }
        self.list()
    }

    /// Leave the directory on top, which has nothing left to enter, for its
    /// parent, opened again if it was let go.
    fn ascend(&mut self) -> Result<(), WalkRefusal> {
        let child = self.frames.pop().expect("a directory on top");
        self.leave(&child);
        let Some(parent) = self.frames.len().checked_sub(1) else {
            return Ok(());
        };
        if self.frames[parent].fd.is_some() {
            return Ok(());
        }
        let expected = self.frames[parent].identity;
        let through_parent = child.fd.as_ref().and_then(|fd| {
            rustix::fs::openat(fd, c"..", DIRECTORY, Mode::empty())
                .ok()
                .filter(|fd| rustix::fs::fstat(fd).is_ok_and(|s| identity(&s) == expected))
        });
        let reopened = through_parent.or_else(|| self.reopen(parent));
        if let Some(fd) = reopened {
            self.frames[parent].fd = Some(fd);
            return Ok(());
        }
        let refusal = WalkRefusal::Changed(self.shown_path());
        self.fail(refusal)?;
        // Afterwards: what is left of it cannot be reached, and is left to
        // a later walk.
        self.frames[parent].pending.clear();
        Ok(())
    }

    /// The walk's path and the quarantine's cursor back at the parent of
    /// `frame`, which was on top.
    fn leave(&mut self, frame: &Frame) {
        self.path.truncate(frame.parent_len);
        let depth = self.frames.len();
        if let Some(mover) = self.mover.as_mut()
            && let Some((dest, at)) = mover.dest.take()
        {
            mover.dest = if at == depth {
                // Up with the walk; the root's is let go as the walk ends.
                depth.checked_sub(1).and_then(|up| {
                    rustix::fs::openat(&dest, c"..", DIRECTORY, Mode::empty())
                        .ok()
                        .map(|fd| (fd, up))
                })
            } else {
                Some((dest, at))
            };
        }
    }

    /// Open the directory at `index` again by name from the nearest held
    /// directory above it, each the same directory it was.
    fn reopen(&self, index: usize) -> Option<OwnedFd> {
        let from = (0..index).rev().find(|&i| self.frames[i].fd.is_some())?;
        let mut current = rustix::fs::openat(
            self.frames[from].fd.as_ref()?,
            c".",
            DIRECTORY,
            Mode::empty(),
        )
        .ok()?;
        for frame in &self.frames[from + 1..=index] {
            current =
                rustix::fs::openat(&current, frame.name.as_os_str(), DIRECTORY, Mode::empty())
                    .ok()?;
            if rustix::fs::fstat(&current).map(|s| identity(&s)).ok()? != frame.identity {
                return None;
            }
        }
        Some(current)
    }

    /// Move `name`, in the directory on top, aside: into the quarantine at
    /// its place, or, when that is on another filesystem, refused, or there
    /// is none, renamed in its own directory. `None` when nothing is there
    /// any more.
    ///
    /// The directory it is moved out of, and a directory moved itself, that
    /// the host's user owns and cannot write, are given their owner's write
    /// first, each through its own handle, and named in `restored`: a
    /// process could otherwise keep a `.git` where it is by taking write
    /// away from it or from the directory holding it (**Provisional**).
    fn move_aside(&mut self, name: &OsStr, file_type: FoundType) -> Option<QuarantineOutcome> {
        #[cfg(test)]
        if tests::REFUSE_MOVING.with(std::cell::Cell::get) {
            return Some(QuarantineOutcome::LeftInPlace);
        }
        let top = self.frames.len() - 1;
        let parent = self.frames[top]
            .fd
            .as_ref()
            .expect("the top directory is held");
        // The walk's path is the found path's; its directory's is the part
        // before its last component, `.` for the root.
        let parent_shown = match self.path.rsplit_once('/') {
            Some((dir, _)) if top > 0 => dir.to_owned(),
            _ => ".".to_owned(),
        };
        match writable(parent) {
            Ok(false) => {}
            Ok(true) => {
                tracing::warn!(path = %parent_shown,
                    "a directory in a workspace was made unwritable; its owner's write was given back");
                self.restored.push(parent_shown);
            }
            Err(errno) => {
                tracing::warn!(%errno, path = %self.path,
                    "a protected path's directory could not be made writable to set it aside");
                return Some(QuarantineOutcome::LeftInPlace);
            }
        }
        if file_type == FoundType::Directory
            && let Ok(handle) = rustix::fs::openat(parent, name, HANDLE, Mode::empty())
            && let Ok(stat) = rustix::fs::fstat(&handle)
        {
            const OWNER_WRITE: u32 = 0o200;
            let mode = stat.st_mode & 0o7777;
            if stat.st_uid == self.me
                && mode & OWNER_WRITE == 0
                && give_back(&handle, mode | OWNER_WRITE).is_ok()
            {
                tracing::warn!(path = %self.path,
                    "a protected directory was made unwritable; its owner's write was given back to move it");
                self.restored.push(self.path.clone());
            }
        }
        if let Some(target) = self.destination() {
            let parent = self.frames[top]
                .fd
                .as_ref()
                .expect("the top directory is held");
            match rustix::fs::renameat_with(parent, name, &target, name, RenameFlags::NOREPLACE) {
                Ok(()) => return Some(QuarantineOutcome::Moved),
                Err(rustix::io::Errno::NOENT) => return None,
                // Another filesystem; a directory whose own mode still
                // refuses it the change of parent (its `..` is rewritten,
                // which needs write on it); or a path already moved there by
                // this walk: renamed in place below, which needs neither.
                Err(
                    rustix::io::Errno::XDEV | rustix::io::Errno::ACCESS | rustix::io::Errno::EXIST,
                ) => {}
                Err(errno) => {
                    tracing::warn!(%errno, path = %self.path,
                        "a protected path could not be moved into quarantine");
                    return Some(QuarantineOutcome::LeftInPlace);
                }
            }
        }
        let parent = self.frames[top]
            .fd
            .as_ref()
            .expect("the top directory is held");
        let mover = self.mover.as_mut().expect("a walk afterwards");
        let walk = (mover.number)();
        for _ in 0..RENAME_ATTEMPTS {
            let Some(renamed) = renamed_in_place(name, mover.process_id, walk) else {
                break;
            };
            match rustix::fs::renameat_with(parent, name, parent, &renamed, RenameFlags::NOREPLACE)
            {
                Ok(()) => return Some(QuarantineOutcome::RenamedInPlace),
                Err(rustix::io::Errno::NOENT) => return None,
                // A name a process made ready: another one.
                Err(rustix::io::Errno::EXIST) => {}
                Err(errno) => {
                    tracing::warn!(%errno, path = %self.path,
                        "a protected path could not be renamed in place");
                    break;
                }
            }
        }
        Some(QuarantineOutcome::LeftInPlace)
    }

    /// The directory in the quarantine for the directory on top, each one
    /// on the way made `0700` where missing; `None` when there is no
    /// quarantine, or it cannot be made.
    fn destination(&mut self) -> Option<OwnedFd> {
        let top = self.frames.len() - 1;
        let mover = self.mover.as_mut()?;
        if mover.walk_root.is_none() {
            let made = mover.quarantine.process_dir(mover.process_id).and_then(|dir| {
                match walk_dir(&dir, (mover.number)()) {
                    Ok(fd) => Some(fd),
                    Err(error) => {
                        tracing::warn!(%error, "the quarantine could not be made; renaming in place");
                        None
                    }
                }
            });
            mover.walk_root = Some(made);
        }
        let walk_root = mover.walk_root.as_ref()?.as_ref()?;
        let (mut current, mut at) = match mover.dest.take() {
            Some(dest) => dest,
            None => (
                rustix::fs::openat(walk_root, c".", DIRECTORY, Mode::empty()).ok()?,
                0,
            ),
        };
        while at < top {
            let name = self.frames[at + 1].name.as_os_str();
            match rustix::fs::mkdirat(&current, name, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(errno) => {
                    tracing::warn!(%errno, "a directory in the quarantine could not be made");
                    mover.dest = Some((current, at));
                    return None;
                }
            }
            match rustix::fs::openat(&current, name, DIRECTORY, Mode::empty()) {
                Ok(next) => {
                    current = next;
                    at += 1;
                }
                Err(errno) => {
                    tracing::warn!(%errno, "a directory in the quarantine could not be opened");
                    mover.dest = Some((current, at));
                    return None;
                }
            }
        }
        let target = rustix::fs::openat(&current, c".", DIRECTORY, Mode::empty()).ok();
        mover.dest = Some((current, at));
        target
    }
}

/// How the directory a walk is to enter was opened.
enum Opened {
    /// Opened to be listed, and whether its owner's read and search had to
    /// be given back first.
    Dir(OwnedFd, bool),
    /// Gone, or no longer a directory, with nothing to enter.
    Gone,
    /// Another user owns it and it cannot be opened: skipped, as the
    /// process could neither have made it nor read it.
    OthersUnreadable(rustix::io::Errno),
    /// At launch: the host's user owns it and cannot read it.
    OwnUnreadable,
    /// At launch: it became a link or a file under the walk.
    Changed,
    /// Afterwards: the host's user owns it and cannot read or search it,
    /// and its mode could not be given back; and which file it is.
    Unrestorable(rustix::io::Errno, (u64, u64)),
    /// It could not be opened for another reason: the host short of
    /// descriptors or memory among them.
    Failed(rustix::io::Errno),
}

impl Opened {
    /// At launch: opened as a directory, never through a link.
    fn from_launch(parent: &OwnedFd, name: &OsStr, me: u32) -> Self {
        match rustix::fs::openat(parent, name, DIRECTORY, Mode::empty()) {
            Ok(fd) => Self::Dir(fd, false),
            Err(rustix::io::Errno::NOENT) => Self::Gone,
            Err(errno @ rustix::io::Errno::ACCESS) => {
                let owner =
                    rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map(|s| s.st_uid);
                // One another user owns cannot be read by the process
                // either, which has this host's user's credentials, nor its
                // mode changed; one the host's user owns can.
                if owner.is_ok_and(|uid| uid == me) {
                    Self::OwnUnreadable
                } else {
                    Self::OthersUnreadable(errno)
                }
            }
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => Self::Changed,
            Err(errno) => Self::Failed(errno),
        }
    }

    /// Afterwards: taken hold of through a handle that names it without
    /// reading it, never through a link, its owner's read and search given
    /// back where a process took them away, then opened through that
    /// handle.
    fn from_handle(parent: &OwnedFd, name: &OsStr, me: u32) -> Self {
        let handle = match rustix::fs::openat(parent, name, HANDLE, Mode::empty()) {
            Ok(handle) => handle,
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Self::Gone;
            }
            Err(errno) => return Self::Failed(errno),
        };
        match searchable(&handle, me) {
            Searchable::Open(fd, changed) => Self::Dir(fd, changed),
            Searchable::Unrestorable(errno) => match rustix::fs::fstat(&handle) {
                Ok(stat) => Self::Unrestorable(errno, identity(&stat)),
                Err(errno) => Self::Failed(errno),
            },
            Searchable::Refused(errno) => Self::OthersUnreadable(errno),
            Searchable::Short(errno) => Self::Failed(errno),
        }
    }
}

/// As [`read_entries`], `left` the entries the listing may still hold,
/// spent by each: `None` once they are spent, or where the directory cannot
/// be listed.
fn read_entries_within(fd: &OwnedFd, left: &mut usize) -> Option<Vec<(OsString, FileType)>> {
    let mut entries = Vec::new();
    for entry in rustix::fs::Dir::read_from(fd).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        *left = left.checked_sub(1)?;
        entries.push((
            OsStr::from_bytes(name.to_bytes()).to_owned(),
            entry.file_type(),
        ));
    }
    Some(entries)
}

/// The entry `only` of the directory `dir`, and those that say git takes the
/// directory for a repository, each where it is there: what a walk down to one
/// path needs of a directory on the way.
fn entries_named(dir: &OwnedFd, only: &OsStr) -> rustix::io::Result<Vec<(OsString, FileType)>> {
    let mut entries: Vec<(OsString, FileType)> = Vec::new();
    for name in [only]
        .into_iter()
        .chain(["HEAD", "objects", "refs", "commondir"].map(OsStr::new))
    {
        match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if entries.iter().all(|(had, _)| had != name) => {
                entries.push((name.to_owned(), FileType::from_raw_mode(stat.st_mode)));
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(entries)
}

/// The entries of the directory `fd` holds, but `.` and `..`, each with the
/// type the listing gave.
fn read_entries(fd: &OwnedFd) -> rustix::io::Result<Vec<(OsString, FileType)>> {
    let mut entries = Vec::new();
    let mut listing = rustix::fs::Dir::read_from(fd)?;
    for entry in listing.by_ref() {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        entries.push((
            OsStr::from_bytes(name.to_bytes()).to_owned(),
            entry.file_type(),
        ));
    }
    Ok(entries)
}

/// A name for `leaf` renamed in its own directory: one no rule treats as a
/// `.git` or a `.oath`, naming the process and the walk, and ending in
/// sixteen random hexadecimal digits a process cannot foresee, so it cannot
/// make the name ready beforehand and keep the path where it is. `None` when
/// the system has no randomness to give.
fn renamed_in_place(leaf: &OsStr, process_id: ProcessId, walk: u32) -> Option<OsString> {
    let mut bits = [0_u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bits).ok()?;
    let random: String = bits.iter().map(|b| format!("{b:02x}")).collect();
    let mut renamed = leaf.to_owned();
    renamed.push(format!("{RENAMED_SUFFIX}{process_id}-{walk}-{random}"));
    Some(renamed)
}

/// Walk `root` before a writable sandbox is mounted over it, and find every
/// protected path to bind read-only: each nested `.git`, each nested `.oath`,
/// each directory git takes as a repository without one, and each classified
/// path `rules` does not leave writable. The root's own `.git` and `.oath` are
/// not among them: the backend binds those whatever is there.
///
/// Through directory handles, following no link, holding no more than
/// [`HELD_DIRECTORIES`] of them however wide or deep the workspace, and
/// entering no directory deeper than [`MAX_WALKED_PATH_BYTES`]. Each entry
/// costs the walk once, and a glob is matched against its path alone, so
/// the walk is linear in the entries it lists, each bounded by the path's
/// bound.
///
/// It finds, whatever the mount, every secret path the process was not granted
/// the read of, a directory holding one it was granted entered rather than
/// masked, and each `.git`'s configuration holding a credential; a classified
/// directory bound read-only whole is entered for the secret paths within it;
/// and a secret file with more than one name is looked for under its others by
/// a second walk, which judges nothing else, so it is masked under each. A
/// read-only mount's walk finds nothing protected from writing, and enters what
/// a writable one would bind.
///
/// It also finds, whatever the mount, every socket and
/// FIFO it lists, and git's own sockets in each `.git` and each directory git
/// takes as a repository, which it does not enter, returned apart with whether
/// a spec can name each; and an editor's settings under a writable mount, found
/// as a classified path is.
///
/// `below` narrows it to one path, and what lies within it where it is `deep`,
/// or is empty for the whole folder. Narrowed, a directory on the way is not
/// listed, so that it costs the path's length alone, and the other names a
/// secret file has are looked for nowhere.
fn launch_paths(
    root: &Path,
    rules: &Rules,
    writable: bool,
    bounds: Option<crate::isolation::walk::Bounds>,
    (below, deep): (&str, bool),
) -> Result<LaunchPaths, WalkRefusal> {
    let walk = |aliases: Option<std::collections::HashSet<(u64, u64)>>| {
        let mut walk = Walk {
            rules,
            me: rustix::process::getuid().as_raw(),
            path: String::new(),
            frames: Vec::new(),
            found: Vec::new(),
            mover: None,
            restored: Vec::new(),
            incomplete: false,
            writable: writable && aliases.is_none(),
            aliases,
            judge: crate::secret_paths::SecretJudge::new(Arc::clone(&rules.secrets)),
            channels: Vec::new(),
            budget: bounds.map(Budget::new),
            narrow: below
                .split('/')
                .filter(|name| !name.is_empty())
                .map(OsString::from)
                .collect(),
            shallow: !deep,
        };
        walk.run(root).map(|()| {
            let stamps = walk.budget.map(|b| b.stamps).unwrap_or_default();
            (walk.found, walk.channels, stamps)
        })
    };
    let (mut found, channels, stamps) = walk(None)?;
    let linked: std::collections::HashSet<(u64, u64)> = found
        .iter()
        .filter(|f| f.kind == ProtectedPathKind::Secret && f.file_type == FoundType::File)
        .filter(|f| f.links > 1)
        .map(|f| f.identity)
        .collect();
    if !linked.is_empty() && below.is_empty() {
        let masked_whole: Vec<String> = found
            .iter()
            .filter(|f| f.kind == ProtectedPathKind::Secret && f.file_type == FoundType::Directory)
            .map(|f| f.relative.clone())
            .collect();
        for alias in walk(Some(linked))?.0 {
            // Masked already, or within a directory masked whole, where a
            // sandbox could not bind it.
            if found.iter().any(|f| f.relative == alias.relative)
                || masked_whole.iter().any(|d| within(&alias.relative, d))
            {
                continue;
            }
            found.push(alias);
        }
        if found.len() + channels.len() > MAX_BOUND_PATHS {
            return Err(WalkRefusal::TooMany);
        }
    }
    found.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok((found, channels, stamps))
}

/// Walk `launch`'s workspace afterwards and move aside each protected path
/// that is not what it bound, as it is found.
///
/// A directory the host's user owns that its owner cannot read or search
/// was made so while the process ran, since the launch refuses one: the
/// process, as that user, could hide a `.git` from the walk by `chmod 000`
/// and the person would meet it once they restored the mode. Its owner's
/// read and search are given back through a handle that follows no link,
/// and it is walked as any other; one whose mode cannot be given back, and
/// one deeper than the walk enters, is set aside whole, as
/// [`ProtectedPathKind::Unreadable`] (**Provisional**). One another user owns
/// is skipped, as the process can neither have made it nor read it.
///
/// Whatever it cannot look at, or move, it logs and goes past, and says the
/// walk is incomplete; what it found and moved is kept.
fn after_walk(
    launch: &ProtectedLaunch,
    process_id: ProcessId,
    quarantine: &Quarantine,
    number: &mut dyn FnMut() -> u32,
) -> Walked {
    let bound = launch
        .bound
        .iter()
        .map(|b| (b.relative.as_str(), b))
        .collect();
    let mut walk = Walk {
        rules: &launch.rules,
        me: rustix::process::getuid().as_raw(),
        path: String::new(),
        frames: Vec::new(),
        found: Vec::new(),
        mover: Some(Mover {
            bound,
            kept: &launch.kept,
            quarantine,
            process_id,
            number,
            walk_root: None,
            dest: None,
            found: Vec::new(),
        }),
        restored: Vec::new(),
        incomplete: false,
        writable: true,
        aliases: None,
        judge: crate::secret_paths::SecretJudge::new(Arc::default()),
        channels: Vec::new(),
        budget: None,
        narrow: Vec::new(),
        shallow: false,
    };
    if let Err(refusal) = walk.run(&launch.root) {
        tracing::warn!(process = %process_id, %refusal,
            "a process's workspace could not be walked for protected paths");
        walk.incomplete = true;
    }
    let found = walk.mover.map(|m| m.found).unwrap_or_default();
    Walked {
        found,
        restored: walk.restored,
        incomplete: walk.incomplete,
    }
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
    /// It could not be opened because the host is short of descriptors or
    /// memory, whoever owns it: not judged, and the walk not complete.
    Short(rustix::io::Errno),
}

/// Open the directory `handle` names to list it, first giving its owner
/// back read and search when the host's user, `me`, owns it and lacks
/// either. The mode is changed through `handle` itself, which follows no
/// link and names the one directory judged, and the directory is opened
/// through it, so what is changed and what is entered are the same file.
///
/// Only a directory another user owns is ever skipped: one the host's user
/// owns that cannot be opened is set aside whole, unless the host is short
/// of descriptors or memory, which says nothing of the directory.
fn searchable(handle: &OwnedFd, me: u32) -> Searchable {
    let stat = match rustix::fs::fstat(handle) {
        Ok(stat) => stat,
        Err(errno) if transient(errno) => return Searchable::Short(errno),
        Err(errno) => return Searchable::Refused(errno),
    };
    let owned = stat.st_uid == me;
    let mode = stat.st_mode & 0o7777;
    let mut changed = false;
    if owned && mode & OWNER_READ_SEARCH != OWNER_READ_SEARCH {
        if let Err(errno) = give_back(handle, mode | OWNER_READ_SEARCH) {
            if transient(errno) {
                return Searchable::Short(errno);
            }
            return Searchable::Unrestorable(errno);
        }
        changed = true;
    }
    match rustix::fs::openat(handle, c".", DIRECTORY, Mode::empty()) {
        Ok(dir) => Searchable::Open(dir, changed),
        Err(errno) if transient(errno) => Searchable::Short(errno),
        // Changed again since, or refused despite its mode: not judged.
        Err(errno) if owned => Searchable::Unrestorable(errno),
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

/// What a launch protected: the paths it binds read-only, what the walk
/// afterwards judges by, and the paths it masks.
#[derive(Debug, Clone)]
pub struct ProtectedLaunch {
    root: PathBuf,
    rules: Rules,
    bound: Vec<Bound>,
    kept: Vec<Kept>,
    masked: Vec<Mask>,
    writable: bool,
    /// For a workspace asked for writable that is read-only, the person's
    /// configuration lying in its root: whether the root holds a `.git`.
    narrowed: Option<bool>,
}

/// One path a launch masks, relative to the workspace's root, and how: a secret
/// path's, a socket's or a FIFO's, found by the same walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mask {
    /// Where, relative to the workspace's root.
    pub relative: String,
    /// What is shown in its place.
    pub kind: MaskKind,
}

/// What a launch shows in a masked path's place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskKind {
    /// A secret file's: an empty read-only file
    /// ([`oath_core::sandbox::MountSource::SecretPath`]).
    SecretFile,
    /// A secret directory's: an empty read-only directory
    /// ([`oath_core::sandbox::MountSource::SecretPath`]).
    SecretDirectory,
    /// A `.git/config` holding a credential: this copy of it without the
    /// credential ([`oath_core::sandbox::MountSource::SecretRedacted`]).
    Redacted(String),
    /// A Unix socket's or a FIFO's: an empty read-only file, which neither
    /// `connect(2)` nor `open(2)` reaches a program outside the sandbox
    /// through ([`oath_core::sandbox::MountSource::ChannelMask`]).
    Channel,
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

/// A directory a file of the person's configuration lies in, bound read-only
/// whole or lying within one that is.
#[derive(Debug, Clone)]
struct Kept {
    /// Where, relative to the workspace's root; empty for the root itself.
    relative: String,
    identity: (u64, u64),
    /// Held while the process may run, so that no other directory is given
    /// its inode's number.
    _held: Arc<OwnedFd>,
}

/// The directory `relative` lies in, empty for the root.
fn parent_of(relative: &str) -> &str {
    relative.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// The directories under `root` the person's configuration is, or a file of
/// it lies in, those that are there, each opened from the root through no
/// link.
fn kept_directories(root: &Path, configuration: &[KeptHere]) -> Result<Vec<Kept>, WalkRefusal> {
    let directories: std::collections::BTreeSet<&str> = configuration
        .iter()
        .map(|kept| {
            if kept.directory {
                kept.relative.as_str()
            } else {
                parent_of(&kept.relative)
            }
        })
        .collect();
    let io = |relative: &str, errno: rustix::io::Errno| {
        WalkRefusal::Io(format!("{relative}: {}", std::io::Error::from(errno)))
    };
    let top = rustix::fs::open(root, HANDLE, Mode::empty()).map_err(|e| io(".", e))?;
    let mut kept = Vec::new();
    for relative in directories {
        let at = if relative.is_empty() { "." } else { relative };
        let opened = rustix::fs::openat2(
            &top,
            at,
            HANDLE,
            Mode::empty(),
            rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_SYMLINKS,
        );
        let held = match opened {
            Ok(held) => held,
            // Not there: a process may make it, and what of the
            // configuration it puts in it is set aside.
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => continue,
            Err(errno) => return Err(io(at, errno)),
        };
        let stat = rustix::fs::fstat(&held).map_err(|e| io(at, e))?;
        kept.push(Kept {
            relative: relative.to_owned(),
            identity: identity(&stat),
            _held: Arc::new(held),
        });
    }
    Ok(kept)
}

impl ProtectedLaunch {
    /// The paths to bind read-only, relative to the workspace's root.
    #[must_use]
    pub fn bound(&self) -> Vec<&str> {
        self.bound.iter().map(|b| b.relative.as_str()).collect()
    }

    /// The paths to mask, in path order.
    #[must_use]
    pub fn masked(&self) -> &[Mask] {
        &self.masked
    }

    /// What a launch by these rules would mask of the workspace, whose root is
    /// `root` now, at `below`, a path relative to it, or at a directory it lies
    /// in, and, where `deep`, within it: judged by the launch's own walk, down to
    /// that path and no other.
    ///
    /// # Errors
    ///
    /// As [`launch_walk`]'s.
    pub fn masked_now(
        &self,
        root: &Path,
        below: &str,
        deep: bool,
    ) -> Result<Vec<Mask>, WalkRefusal> {
        let (found, channels, _) = launch_paths(root, &self.rules, false, None, (below, deep))?;
        Ok(narrowed_to(masks_of(found, channels)?.0, below))
    }

    /// What makes a path of the workspace secret.
    #[must_use]
    pub const fn secrets(&self) -> &Arc<crate::secret_paths::SecretRules> {
        &self.rules.secrets
    }

    /// Bind the directories the person's configuration lies in, each but
    /// one that lies within what is bound already; or, where one is the root,
    /// have the whole workspace read-only.
    fn keep_configuration(&mut self) -> Result<(), WalkRefusal> {
        self.kept = kept_directories(&self.root, &self.rules.configuration)?;
        if self.kept.iter().any(|kept| kept.relative.is_empty()) {
            self.writable = false;
            self.bound.clear();
            self.narrowed = Some(std::fs::symlink_metadata(self.root.join(".git")).is_ok());
            return Ok(());
        }
        for kept in &self.kept {
            if !self
                .bound
                .iter()
                .any(|bound| within(&kept.relative, &bound.relative))
            {
                self.bound.push(Bound {
                    relative: kept.relative.clone(),
                    kind: Some(ProtectedPathKind::PersonConfiguration),
                    identity: Some(kept.identity),
                });
            }
        }
        self.bound.sort_by(|a, b| a.relative.cmp(&b.relative));
        if self.bound.len() + self.masked.len() > MAX_BOUND_PATHS {
            return Err(WalkRefusal::TooMany);
        }
        Ok(())
    }

    /// The folders the person's configuration lies in, read-only to the
    /// process: `.` for the workspace's own root.
    #[must_use]
    pub fn kept(&self) -> Vec<String> {
        if self.narrowed.is_some() {
            return vec![".".to_owned()];
        }
        self.kept
            .iter()
            .filter(|kept| {
                !self.kept.iter().any(|other| {
                    other.relative != kept.relative && within(&kept.relative, &other.relative)
                })
            })
            .map(|kept| kept.relative.clone())
            .collect()
    }

    /// Whether the workspace was asked for writable and is read-only, the
    /// person's configuration lying in its root, and then whether the root
    /// holds a `.git`.
    #[must_use]
    pub const fn narrowed(&self) -> Option<bool> {
        self.narrowed
    }

    /// Whether the workspace is mounted writable, so its protected paths
    /// are watched until its process ends.
    #[must_use]
    pub const fn writable(&self) -> bool {
        self.writable
    }
}

/// Walk a workspace at `root` before its sandbox is built, for a process
/// `context` runs under `protection`, mounted `writable` or read-only: a
/// writable one's protected paths to bind read-only, and either one's secret
/// paths to mask.
///
/// # Errors
///
/// Returns why the sandbox is refused: a protected path that is a link,
/// more than [`MAX_BOUND_PATHS`] paths to bind and mask, a directory the
/// host's user owns that cannot be read under a writable mount, a path to
/// bind or mask whose name is not UTF-8, a directory that changed under the
/// walk, one deeper than [`MAX_WALKED_PATH_BYTES`], a root git takes as a
/// repository under a writable mount, or a workspace that cannot be read.
pub fn launch_walk(
    root: &Path,
    protection: &Protection,
    context: &CapabilityContext,
    writable: bool,
) -> Result<ProtectedLaunch, WalkRefusal> {
    let mut rules = protection.rules(context);
    // A view of the root is a copy, and what is changed in a copy of the
    // person's configuration reaches theirs by no publish.
    if !protection.classified.is_root(root) {
        rules.configuration = Arc::default();
    }
    let (found, channels, _) = launch_paths(root, &rules, writable, None, ("", true))?;
    let (masked, bound) = masks_of(found, channels)?;
    let mut launch = ProtectedLaunch {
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
        kept: Vec::new(),
        narrowed: None,
        masked,
        writable,
    };
    if writable && !launch.rules.configuration.is_empty() {
        launch.keep_configuration()?;
    }
    Ok(launch)
}

/// Those of `masks` at `below`, within it, or at a directory it lies in.
fn narrowed_to(mut masks: Vec<Mask>, below: &str) -> Vec<Mask> {
    masks.retain(|mask| within(&mask.relative, below) || within(below, &mask.relative));
    masks
}

/// What a launch's walk found, as the masks it lays and the paths it binds
/// read-only, or why the sandbox is refused: a protected path that is a
/// link, one whose name is not UTF-8, or more than [`MAX_BOUND_PATHS`].
fn masks_of(
    found: Vec<FoundPath>,
    channels: Vec<Channel>,
) -> Result<(Vec<Mask>, Vec<FoundPath>), WalkRefusal> {
    if let Some(link) = found.iter().find(|f| f.file_type == FoundType::Link) {
        return Err(WalkRefusal::Link(link.relative.clone()));
    }
    if found.iter().any(|f| !f.named) || channels.iter().any(|(_, named)| !named) {
        return Err(WalkRefusal::Unnamed);
    }
    if found.len() + channels.len() > MAX_BOUND_PATHS {
        return Err(WalkRefusal::TooMany);
    }
    let (secret, bound): (Vec<FoundPath>, Vec<FoundPath>) = found
        .into_iter()
        .partition(|f| f.kind == ProtectedPathKind::Secret);
    let mut masked: Vec<Mask> = secret
        .into_iter()
        .map(|found| Mask {
            relative: found.relative,
            kind: match (found.redacted, found.file_type) {
                (Some(copy), _) => MaskKind::Redacted(copy),
                (None, FoundType::Directory) => MaskKind::SecretDirectory,
                (None, _) => MaskKind::SecretFile,
            },
        })
        .chain(channels.into_iter().map(|(relative, _)| Mask {
            relative,
            kind: MaskKind::Channel,
        }))
        .collect();
    masked.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok((masked, bound))
}

/// What a toolchain folder's walk found: the masks a sandbox binding it
/// lays, each relative to the folder, and each directory it listed by its
/// change time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainWalk {
    masked: Vec<Mask>,
    stamps: Vec<DirectoryStamp>,
}

impl ToolchainWalk {
    /// The paths to mask, relative to the folder, in path order.
    #[must_use]
    pub fn masked(&self) -> &[Mask] {
        &self.masked
    }

    /// The same, those at `below`, within it, or at a directory it lies in.
    #[must_use]
    pub fn masked_at(self, below: &str) -> Vec<Mask> {
        narrowed_to(self.masked, below)
    }

    /// Each directory listed, by its change time.
    #[must_use]
    pub fn stamps(&self) -> &[DirectoryStamp] {
        &self.stamps
    }

    /// Whether the walk still holds for the folder at `root`: every
    /// directory it listed is still there, the same directory, with the
    /// same change time, so no entry was made, removed or renamed in any. A
    /// file changed in place changes no directory's: a folder's cargo
    /// configuration is judged at each launch for that reason
    /// ([`crate::secret_paths::judge_cargo_config`]).
    #[must_use]
    pub fn holds_under(&self, root: &Path) -> bool {
        !self.stamps.is_empty() && self.stamps.iter().all(|stamp| stamp.holds_under(root))
    }
}

/// Walk a toolchain folder at `root` a person declared, as a read-only
/// workspace's launch walk does: through directory handles, following no link,
/// every secret path `secrets` names, by the built-in globs and the person's
/// `secret_paths`, and every socket and FIFO found to be masked, a
/// `.git/config` holding a credential among them as its redacted copy; nothing
/// is granted, since no grant names a path in a toolchain folder. Bounded as
/// the host's walks are, `bounds`, every directory listed stamped, so the walk
/// is kept and made again only when one changes. Of `below` alone, where it
/// names a path, and what lies within it where it says so, as
/// [`ProtectedLaunch::masked_now`] is.
///
/// # Errors
///
/// As [`launch_walk`]'s, and [`WalkRefusal::Bounded`] past `bounds`.
pub fn toolchain_walk(
    root: &Path,
    secrets: Arc<crate::secret_paths::SecretRules>,
    bounds: crate::isolation::walk::Bounds,
    below: (&str, bool),
) -> Result<ToolchainWalk, WalkRefusal> {
    let rules = Rules {
        configuration: Arc::default(),
        globs: Arc::new(Vec::new()),
        broker: None,
        context: None,
        secrets,
        reading: Vec::new(),
        editors: false,
    };
    let (found, channels, stamps) = launch_paths(root, &rules, false, Some(bounds), below)?;
    let (masked, _) = masks_of(found, channels)?;
    Ok(ToolchainWalk { masked, stamps })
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
    /// Whether the process has ended, its last walk asked for: every walk
    /// from then on is a last one.
    ended: std::sync::atomic::AtomicBool,
    /// Whether a last walk looked everywhere, after which none is made.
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
            ended: std::sync::atomic::AtomicBool::new(false),
            finished: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The process watched.
    #[must_use]
    pub const fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// The folder what it sets aside is kept in, where the host keeps any.
    #[must_use]
    pub fn kept_in(&self) -> Option<PathBuf> {
        self.quarantine.process_dir(self.process_id)
    }

    /// Whose authority it ran under.
    #[must_use]
    pub const fn context(&self) -> &CapabilityContext {
        &self.context
    }

    /// Whether a walk after its end looked everywhere, so none is made
    /// again.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.finished.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Walk the workspace again and quarantine every protected path not
    /// bound at launch, the same file at the same path. `last` at the process's
    /// end. Returns what was found and what became of each, by path, the
    /// directories whose owner's read and search the walk gave back, and
    /// whether it could not look everywhere.
    ///
    /// A walk that could not look everywhere, or left something in place,
    /// is made again at once, three times in all (`WALK_ATTEMPTS`), under the
    /// same number, what each found kept. One after the process's end that
    /// still could not leaves the watch unfinished, so the walk at its
    /// session's next root turn's end makes it again (**Provisional**); a last
    /// walk that did leaves it finished.
    pub fn check(&self, last: bool) -> Walked {
        let mut walks = self
            .walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.finished() {
            return Walked::default();
        }
        if last {
            self.ended.store(true, std::sync::atomic::Ordering::Release);
        }
        let last = self.ended.load(std::sync::atomic::Ordering::Acquire);
        let walked = walk_again(&self.launch, self.process_id, &self.quarantine, || {
            *walks += 1;
            *walks
        });
        if last && !walked.incomplete {
            self.finished
                .store(true, std::sync::atomic::Ordering::Release);
        }
        walked
    }
}

/// Walk `launch`'s workspace again and quarantine every protected path that
/// is not one it bound, numbering the walk by `number` only when there is
/// something to move, again while it could not look everywhere, up to
/// [`WALK_ATTEMPTS`] times, every attempt's findings kept.
fn walk_again(
    launch: &ProtectedLaunch,
    process_id: ProcessId,
    quarantine: &Quarantine,
    number: impl FnOnce() -> u32,
) -> Walked {
    let mut number = Some(number);
    let mut assigned = None;
    let mut numbered =
        || *assigned.get_or_insert_with(|| number.take().map_or(1, |number| number()));
    let mut walked = Walked::default();
    // By path, a later attempt's outcome for a path standing in place still
    // taking the earlier's.
    let mut found = std::collections::BTreeMap::new();
    for attempt in 1..=WALK_ATTEMPTS {
        let this = after_walk(launch, process_id, quarantine, &mut numbered);
        found.extend(this.found.into_iter().map(|f| (f.path.clone(), f)));
        walked.restored.extend(this.restored);
        walked.incomplete = this.incomplete;
        if !this.incomplete {
            break;
        }
        tracing::warn!(process = %process_id, attempt,
            "a process's workspace could not be walked everywhere for protected paths");
    }
    walked.found = found.into_values().collect();
    walked.restored.sort();
    walked.restored.dedup();
    walked
}

/// Walk, for a host's recovery, the workspace at `root` of a process whose
/// host stopped before walking it at the process's end, and quarantine
/// every `.git`, `.oath` and directory git takes as a repository at any
/// depth that is not at a place `bound` names, the paths its recorded spec
/// bound read-only, relative to the workspace's root.
///
/// Judged by place alone, since a spec records no file's identity, and by
/// the fixed kinds alone, since a classified path is a policy's and
/// recovery reads none (**Provisional**). The process has ended: its
/// sandbox was ended first by the recovery's sweep. The walk's number in
/// the quarantine follows any its process's earlier walks made. Returns
/// what was found and what became of each, as [`ProtectedWatch::check`]
/// does, and whether it could not look everywhere, which is logged.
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
            configuration: Arc::default(),
            broker: None,
            context: None,
            secrets: Arc::default(),
            reading: Vec::new(),
            editors: false,
        },
        masked: Vec::new(),
        writable: true,
        bound: bound
            .iter()
            .map(|relative| Bound {
                relative: relative.clone(),
                kind: None,
                identity: None,
            })
            .collect(),
        kept: Vec::new(),
        narrowed: None,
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
    /// that a process had made unreadable or unwritable to their owner and
    /// whose owner's read and search, or write, the walk gave back.
    pub restored: Vec<String>,
    /// Whether the walk could not look everywhere, or left a protected path
    /// in place: the workspace is not known to hold no other, and a later
    /// walk tries again.
    pub incomplete: bool,
}

impl Walked {
    /// Whether there is nothing to record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.found.is_empty() && self.restored.is_empty() && !self.incomplete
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

/// The first directory, relative to `root` (`.` for the root itself), that
/// writing `paths` there would leave a directory git takes as a repository
/// while changing something within it: a `HEAD` with `objects` and `refs`,
/// or with a `commondir`, standing there or among `paths`. `None` when there is
/// none.
///
/// A file tool's write, and a change set's publish, is refused for it, as
/// one under a `.git` is: such a directory's `config` runs `core.fsmonitor` and
/// its hooks when a person types a git command there, so writing one, or
/// completing one, is git metadata's mutation whatever it is named. Judged by
/// git's own names, as git on this filesystem reads them, each standing
/// whatever it is; a deletion is judged as a write.
#[must_use]
pub fn repository_written<'a>(
    root: &Path,
    paths: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    let mut written: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut directories: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for path in paths {
        written.insert(path);
        directories.insert("");
        for (at, _) in path.match_indices('/') {
            written.insert(&path[..at]);
            directories.insert(&path[..at]);
        }
    }
    directories.into_iter().find_map(|directory| {
        let present = |name: &str| {
            let relative = if directory.is_empty() {
                name.to_owned()
            } else {
                format!("{directory}/{name}")
            };
            written.contains(relative.as_str()) || root.join(&relative).symlink_metadata().is_ok()
        };
        let holds =
            present("HEAD") && ((present("objects") && present("refs")) || present("commondir"));
        holds.then(|| {
            if directory.is_empty() {
                ".".to_owned()
            } else {
                directory.to_owned()
            }
        })
    })
}

/// What a failed command's result says of `folders`, read-only to it since the
/// person's configuration lies in them.
#[must_use]
pub fn read_only_notice(folders: &[String]) -> Option<String> {
    let named = match folders {
        [] => return None,
        [whole] if whole == "." => "This whole folder is".to_owned(),
        [one] => format!("{one}/ is"),
        many => format!("{}/ are", many.join("/, ")),
    };
    Some(format!(
        "{named} read-only to a command, since this person's own oath configuration is kept \
         there. The file tools write the other files there; what is of the configuration is the \
         person's to change."
    ))
}

/// What the agent is told of protected paths a process created: one line,
/// naming each with what became of it.
#[must_use]
pub fn notice(found: &[ProtectedPathFound]) -> Option<String> {
    told(found, found.len(), false)
}

/// What the agent is told of a recorded attempt: as [`notice`], counting
/// every path found, not only those listed, and saying when the walk could
/// not look everywhere.
#[must_use]
pub fn attempt_notice(attempt: &oath_core::event::ProtectedPathAttempt) -> Option<String> {
    told(
        &attempt.paths,
        usize::try_from(attempt.count).unwrap_or(usize::MAX),
        attempt.incomplete,
    )
}

fn told(found: &[ProtectedPathFound], count: usize, incomplete: bool) -> Option<String> {
    let partial = if incomplete {
        " The host could not look through the whole workspace for protected paths, or could \
         not set one aside; it looks again at a later turn's end, and until then the folder \
         may hold one a person's git command would run."
    } else {
        ""
    };
    if found.is_empty() {
        return incomplete.then(|| partial.trim_start().to_owned());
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
    let more = count.saturating_sub(listed.len());
    let unreadable = if found
        .iter()
        .any(|f| f.kind == ProtectedPathKind::Unreadable)
    {
        " A directory the host could not look inside, made unreadable or nested deeper than \
         it walks, is set aside whole."
    } else {
        ""
    };
    Some(format!(
        "The process created protected path(s) it was not granted, which the host set aside \
         rather than leave writable: {}{}. Nothing was deleted; a person may move one back, \
         and one that was there before may be their own, put there while the process ran. \
         A `.git`, a `.oath` or a directory git takes as a repository is changed through the \
         person, not a process, as is a file their own oath configuration is a link to, and a \
         path a policy classifies, or an editor's settings, needs \
         workspace.protected_path_write.{unreadable}{partial}",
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

        /// Whether every move is refused, on this thread, each path left
        /// in place.
        pub(super) static REFUSE_MOVING: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };

        /// Run on this thread before the walk afterwards moves each path
        /// it found, to change the workspace under it.
        pub(super) static BEFORE_MOVE: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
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
        launch_walk(root, protection, &context(), true)
            .unwrap()
            .bound()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn masked(root: &Path, protection: &Protection, writable: bool) -> Vec<(String, MaskKind)> {
        launch_walk(root, protection, &context(), writable)
            .unwrap()
            .masked()
            .iter()
            .map(|m| (m.relative.clone(), m.kind.clone()))
            .collect()
    }

    // At launch, a read-only mount's walk as well as a writable one's masks
    // every secret path, a file as a file and a directory whole, in any case
    // and by a short name, at any depth, and binds nothing read-only for a
    // read-only mount.
    #[test]
    fn the_walk_masks_every_secret_path_under_either_mount_and_binds_only_a_writable_ones() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["src", "deep/er", ".aws", "sub/.git"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        for file in [
            ".env",
            ".env.example",
            "src/lib.rs",
            "deep/er/.ENV",
            "deep/er/ENV~1",
            "deep/tls.key",
            ".aws/credentials",
        ] {
            std::fs::write(root.path().join(file), "TOKEN=1").unwrap();
        }
        let protection = Protection::classified(ClassifiedPaths::none());
        let expected = vec![
            (".aws/credentials".to_owned(), MaskKind::SecretFile),
            (".env".to_owned(), MaskKind::SecretFile),
            ("deep/er/.ENV".to_owned(), MaskKind::SecretFile),
            ("deep/er/ENV~1".to_owned(), MaskKind::SecretFile),
            ("deep/tls.key".to_owned(), MaskKind::SecretFile),
        ];
        for writable in [true, false] {
            assert_eq!(masked(root.path(), &protection, writable), expected);
        }
        let read_only = launch_walk(root.path(), &protection, &context(), false).unwrap();
        assert!(read_only.bound().is_empty());
        assert!(!read_only.writable());
        let writable = launch_walk(root.path(), &protection, &context(), true).unwrap();
        assert_eq!(writable.bound(), ["sub/.git"]);
        // A directory a glob names is masked whole, and not entered.
        let vault = ClassifiedPaths::none();
        vault.replace_secrets(vec!["deep".to_owned()], Vec::new());
        assert_eq!(
            masked(root.path(), &Protection::classified(vault), false)
                .into_iter()
                .filter(|(path, _)| path.starts_with("deep"))
                .collect::<Vec<_>>(),
            [("deep".to_owned(), MaskKind::SecretDirectory)]
        );
    }

    // A secret path the process was granted the read of is left unmasked, and a
    // directory holding one is entered so the rest within it is masked.
    #[test]
    fn a_granted_secret_path_is_left_unmasked_and_the_rest_masked() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("vault")).unwrap();
        for file in [".env", "vault/a.txt", "vault/b.txt", "server.pem"] {
            std::fs::write(root.path().join(file), "x").unwrap();
        }
        let classified = ClassifiedPaths::none();
        classified.replace_secrets(vec!["vault".to_owned()], Vec::new());
        let protection = Protection::classified(classified)
            .reading(vec![".env".to_owned(), "vault/a.txt".to_owned()]);
        assert_eq!(
            masked(root.path(), &protection, true),
            [
                ("server.pem".to_owned(), MaskKind::SecretFile),
                ("vault/b.txt".to_owned(), MaskKind::SecretFile),
            ]
        );
    }

    // A secret file's other name, a hard link, is masked too, found by a second
    // walk; a link is not masked, since what it reaches is judged at its own
    // path.
    #[test]
    fn a_secret_files_other_names_are_masked_and_a_link_is_not() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("notes")).unwrap();
        std::fs::write(root.path().join(".env"), "TOKEN=1").unwrap();
        std::fs::hard_link(
            root.path().join(".env"),
            root.path().join("notes/plain.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(".env", root.path().join("pointer")).unwrap();
        // A link named as a secret is not masked either.
        std::os::unix::fs::symlink("notes", root.path().join(".npmrc")).unwrap();
        assert_eq!(
            masked(root.path(), &Protection::fixed(), false),
            [
                (".env".to_owned(), MaskKind::SecretFile),
                ("notes/plain.txt".to_owned(), MaskKind::SecretFile),
            ]
        );
    }

    // A `.git/config` holding a credential, the root's and a nested
    // repository's, is shown as a copy without it, and one that holds none is
    // left as it is.
    #[test]
    fn a_git_config_holding_a_credential_is_redacted_at_any_depth() {
        let root = tempfile::tempdir().unwrap();
        for dir in [".git", "sub/.git", "clean/.git"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let secret = "[remote \"origin\"]\n\turl = https://u:pw@example.com/r.git\n";
        std::fs::write(root.path().join(".git/config"), secret).unwrap();
        std::fs::write(root.path().join("sub/.git/config"), secret).unwrap();
        std::fs::write(
            root.path().join("clean/.git/config"),
            "[remote \"origin\"]\n\turl = https://example.com/r.git\n",
        )
        .unwrap();
        for writable in [true, false] {
            let found = masked(root.path(), &Protection::fixed(), writable);
            let paths: Vec<&str> = found.iter().map(|(p, _)| p.as_str()).collect();
            assert_eq!(paths, [".git/config", "sub/.git/config"]);
            for (_, kind) in &found {
                let MaskKind::Redacted(copy) = kind else {
                    panic!("{kind:?}");
                };
                assert!(copy.contains("https://u@example.com/r.git"), "{copy}");
                assert!(!copy.contains("pw"), "{copy}");
            }
        }
    }

    /// A configuration whose remote carries a password.
    const CREDENTIAL: &str = "[remote \"origin\"]\n\turl = https://u:pw@example.com/r.git\n";

    /// Make `dir` a repository git keeps without a `.git`, its `config`
    /// `config`.
    fn repository_at(dir: &Path, config: &str) {
        std::fs::create_dir_all(dir.join("objects")).unwrap();
        std::fs::create_dir_all(dir.join("refs/heads")).unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(dir.join("config"), config).unwrap();
    }

    /// The masks over the paths of `found`, each a redacted copy without
    /// the password.
    fn redacted(found: &[(String, MaskKind)]) -> Vec<&str> {
        for (path, kind) in found {
            let MaskKind::Redacted(copy) = kind else {
                panic!("{path}: {kind:?}");
            };
            assert!(copy.contains("https://u@example.com/r.git"), "{copy}");
            assert!(!copy.contains("pw"), "{copy}");
        }
        found.iter().map(|(path, _)| path.as_str()).collect()
    }

    // Git writes a superproject's credential into a submodule's repository
    // under `.git/modules` when its URL is relative, so each one's
    // configuration, a name with a `/` in it and a submodule's own submodules
    // among them, the root's `.git` and a nested one's, is shown as a copy
    // without it under either mount; a clean one is left as it is.
    #[test]
    fn a_submodules_configuration_holding_a_credential_is_redacted_under_either_mount() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git")).unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        for module in [
            ".git/modules/lib",
            ".git/modules/a/b",
            ".git/modules/lib/modules/inner",
            "sub/.git/modules/x",
        ] {
            repository_at(&root.path().join(module), CREDENTIAL);
        }
        repository_at(
            &root.path().join(".git/modules/clean"),
            "[remote \"origin\"]\n\turl = https://example.com/r.git\n",
        );
        for writable in [true, false] {
            let found = masked(root.path(), &Protection::fixed(), writable);
            assert_eq!(
                redacted(&found),
                [
                    ".git/modules/a/b/config",
                    ".git/modules/lib/config",
                    ".git/modules/lib/modules/inner/config",
                    "sub/.git/modules/x/config",
                ],
                "writable: {writable}"
            );
        }
    }

    // A directory git takes as a repository without a `.git`, a bare one, has
    // its configuration and its submodules' judged as a `.git`'s are: under a
    // writable mount, which binds it whole and does not enter it, and under a
    // read-only one, which enters it, the root's own among them.
    #[test]
    fn a_bare_repositorys_configuration_holding_a_credential_is_redacted_under_either_mount() {
        let root = tempfile::tempdir().unwrap();
        repository_at(&root.path().join("vendor/repo.git"), CREDENTIAL);
        repository_at(&root.path().join("vendor/repo.git/modules/lib"), CREDENTIAL);
        repository_at(
            &root.path().join("vendor/clean.git"),
            "[core]\n\tbare = true\n",
        );
        for writable in [true, false] {
            let found = masked(root.path(), &Protection::fixed(), writable);
            assert_eq!(
                redacted(&found),
                [
                    "vendor/repo.git/config",
                    "vendor/repo.git/modules/lib/config"
                ],
                "writable: {writable}"
            );
        }
        let writable = launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap();
        assert_eq!(writable.bound(), ["vendor/clean.git", "vendor/repo.git"]);
        // A root that is one, read-only: its own configuration.
        let bare = tempfile::tempdir().unwrap();
        repository_at(bare.path(), CREDENTIAL);
        let found = masked(bare.path(), &Protection::fixed(), false);
        assert_eq!(redacted(&found), ["config"]);
        // One a secret glob names is masked whole by it, once.
        let classified = ClassifiedPaths::none();
        classified.replace_secrets(vec!["vendor/repo.git/config".to_owned()], Vec::new());
        let found = masked(root.path(), &Protection::classified(classified), false);
        assert_eq!(
            found
                .iter()
                .filter(|(path, _)| path == "vendor/repo.git/config")
                .map(|(_, kind)| kind.clone())
                .collect::<Vec<_>>(),
            [MaskKind::SecretFile]
        );
    }

    // A `modules` the walk cannot judge within its bounds, deeper than it
    // looks, holding more entries than it lists, or naming a directory a spec
    // cannot, is masked whole, nothing within it apart, so no credential in it
    // is shown.
    #[test]
    fn a_modules_past_the_walks_bounds_is_masked_whole() {
        use std::os::unix::ffi::OsStrExt as _;
        // The bound is passed below a repository whose configuration was
        // judged first, which a mask over `modules` must not leave beside it.
        let deep = tempfile::tempdir().unwrap();
        repository_at(&deep.path().join(".git/modules/lib"), CREDENTIAL);
        let mut nested = deep.path().join(".git/modules/lib/modules");
        for _ in 0..=MODULES_DEPTH {
            nested.push("d");
        }
        repository_at(&nested, CREDENTIAL);
        let wide = tempfile::tempdir().unwrap();
        repository_at(&wide.path().join(".git/modules/lib"), CREDENTIAL);
        let many = wide.path().join(".git/modules/many");
        std::fs::create_dir_all(&many).unwrap();
        for index in 0..MODULES_ENTRIES {
            std::fs::write(many.join(index.to_string()), "").unwrap();
        }
        let unnamed = tempfile::tempdir().unwrap();
        repository_at(
            &unnamed
                .path()
                .join(".git/modules")
                .join(OsStr::from_bytes(b"\xff")),
            CREDENTIAL,
        );
        for root in [&deep, &wide, &unnamed] {
            for writable in [true, false] {
                assert_eq!(
                    masked(root.path(), &Protection::fixed(), writable),
                    [(".git/modules".to_owned(), MaskKind::SecretDirectory)],
                    "{}",
                    root.path().display()
                );
            }
        }
        // One the host cannot open is masked whole too, its mode given
        // back before anything is asserted, so its directory is removed.
        let locked = tempfile::tempdir().unwrap();
        repository_at(&locked.path().join(".git/modules/lib"), CREDENTIAL);
        let modules = locked.path().join(".git/modules");
        set_mode(&modules, 0o000);
        let found = masked(locked.path(), &Protection::fixed(), false);
        set_mode(&modules, 0o755);
        assert_eq!(
            found,
            [(".git/modules".to_owned(), MaskKind::SecretDirectory)]
        );
    }

    // A `.git/config` is read through a handle that follows no link and never
    // waits: one that is a link to a file outside holding a credential is not
    // read, so no copy of it is shown, and one that is a FIFO does not hold the
    // launch.
    #[test]
    fn a_git_config_that_is_a_link_or_a_fifo_is_neither_followed_nor_waited_on() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("credentials-store"),
            "[remote \"o\"]\n\turl = https://u:pw@example.com/r\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join(".git")).unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("credentials-store"),
            root.path().join(".git/config"),
        )
        .unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root.path().join("sub/.git/config"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let path = root.path().to_path_buf();
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(masked(&path, &Protection::fixed(), false));
        });
        let found = received
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the walk waited on a FIFO");
        assert!(found.is_empty(), "{found:?}");
    }

    // The walk afterwards judges no secret path, so it enters a directory a
    // glob names and sets aside a `.git` a process planted within it.
    #[test]
    fn a_git_planted_within_a_secret_directory_is_still_set_aside() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("credentials")).unwrap();
        let launch = launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap();
        assert_eq!(
            launch.masked(),
            [Mask {
                relative: "credentials".to_owned(),
                kind: MaskKind::SecretDirectory
            }]
        );
        std::fs::create_dir_all(root.path().join("credentials/.git")).unwrap();
        let watch = ProtectedWatch::new(
            ProcessId::generate(),
            context(),
            launch,
            Quarantine::in_data_dir(data.path()),
        );
        let walked = watch.check(true);
        assert_eq!(walked.found.len(), 1, "{walked:?}");
        assert_eq!(walked.found[0].path, "credentials/.git");
        assert!(!root.path().join("credentials/.git").exists());
    }

    // A classified directory, bound read-only whole, is entered at launch for
    // the secret paths within it, which the binding would leave readable.
    #[test]
    fn a_secret_path_within_a_classified_directory_is_masked() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("deploy")).unwrap();
        std::fs::write(root.path().join("deploy/.env"), "x").unwrap();
        let protection = Protection::classified(ClassifiedPaths::of(["deploy".to_owned()]));
        let launch = launch_walk(root.path(), &protection, &context(), true).unwrap();
        assert_eq!(launch.bound(), ["deploy"]);
        assert_eq!(
            launch.masked(),
            [Mask {
                relative: "deploy/.env".to_owned(),
                kind: MaskKind::SecretFile
            }]
        );
    }

    // Masks count toward the thousand a launch binds, and the walk stops at the
    // bound, never walking on past it.
    #[test]
    fn more_than_a_thousand_masks_refuse_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        for i in 0..=MAX_BOUND_PATHS {
            std::fs::write(root.path().join(format!("{i}.pem")), "x").unwrap();
        }
        // What the walk would refuse for had it gone on.
        std::fs::create_dir(root.path().join("chain")).unwrap();
        chain(&root.path().join("chain"), 2000);
        assert_eq!(
            launch_walk(root.path(), &Protection::fixed(), &context(), false).unwrap_err(),
            WalkRefusal::TooMany
        );
    }

    // The walk afterwards never moves a secret path aside: one a process made
    // it could read.
    #[test]
    fn a_secret_path_a_process_made_is_left_where_it_is() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let launch = launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap();
        std::fs::write(root.path().join(".env"), "x").unwrap();
        let watch = ProtectedWatch::new(
            ProcessId::generate(),
            context(),
            launch,
            Quarantine::in_data_dir(data.path()),
        );
        assert!(watch.check(true).is_empty());
        assert!(root.path().join(".env").is_file());
    }

    /// Make a FIFO at `path`.
    fn fifo(path: &Path) {
        rustix::fs::mkfifoat(rustix::fs::CWD, path, Mode::from_raw_mode(0o600)).unwrap();
    }

    /// The channels `launch_walk` masks, by path.
    fn channels(root: &Path, protection: &Protection, writable: bool) -> Vec<String> {
        masked(root, protection, writable)
            .into_iter()
            .filter(|(_, kind)| *kind == MaskKind::Channel)
            .map(|(path, _)| path)
            .collect()
    }

    // At launch, under either mount, every socket and FIFO the walk lists is
    // masked, at any depth, one named as a secret and one within a classified
    // directory bound read-only among them, since a read-only binding leaves a
    // socket connectable; a link to one is not, since it reaches the mask.
    #[test]
    fn every_socket_and_fifo_is_masked_under_either_mount() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["run", "deep/er", "deploy", "src"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let _listeners = ["run/app.sock", "deploy/ctl.sock", ".env"]
            .map(|path| std::os::unix::net::UnixListener::bind(root.path().join(path)).unwrap());
        fifo(&root.path().join("deep/er/pipe"));
        std::fs::write(root.path().join("src/lib.rs"), "x").unwrap();
        std::os::unix::fs::symlink("run/app.sock", root.path().join("link.sock")).unwrap();
        let protection = Protection::classified(ClassifiedPaths::of(["deploy".to_owned()]));
        for writable in [true, false] {
            assert_eq!(
                channels(root.path(), &protection, writable),
                [".env", "deep/er/pipe", "deploy/ctl.sock", "run/app.sock"],
                "writable {writable}"
            );
        }
        // Still bound read-only where it is classified, under the mask.
        assert_eq!(bound(root.path(), &protection), ["deploy"]);
        // A socket named as a secret is masked as a channel, not as a file.
        assert!(
            !masked(root.path(), &protection, false)
                .iter()
                .any(|(_, kind)| *kind == MaskKind::SecretFile)
        );
    }

    // Inside a `.git` the walk does not enter, git's own socket names are
    // masked where they stand as a socket or a FIFO, in the root's, a nested
    // repository's, and a directory git takes as a repository without one;
    // another name there is not (**Provisional**).
    #[test]
    fn gits_own_sockets_are_masked_in_every_git_and_nothing_else_in_it() {
        let root = tempfile::tempdir().unwrap();
        for dir in [".git", "sub/.git", "bare/objects", "bare/refs"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        std::fs::write(root.path().join("bare/HEAD"), "ref: refs/heads/main\n").unwrap();
        let _listeners = [
            ".git/fsmonitor--daemon.ipc",
            ".git/other.sock",
            "bare/fsmonitor--daemon.ipc",
        ]
        .map(|path| std::os::unix::net::UnixListener::bind(root.path().join(path)).unwrap());
        fifo(&root.path().join("sub/.git/fsmonitor--daemon.ipc"));
        let protection = Protection::fixed();
        assert_eq!(
            channels(root.path(), &protection, true),
            [
                ".git/fsmonitor--daemon.ipc",
                "bare/fsmonitor--daemon.ipc",
                "sub/.git/fsmonitor--daemon.ipc"
            ]
        );
        assert_eq!(bound(root.path(), &protection), ["bare", "sub/.git"]);
        // A `.git` that is a link is not followed for git's sockets: what
        // it reaches is judged at its own path, here outside the folder. A
        // writable mount refuses it; a read-only one launches.
        let outside = tempfile::tempdir().unwrap();
        let _outside_listener =
            std::os::unix::net::UnixListener::bind(outside.path().join("fsmonitor--daemon.ipc"))
                .unwrap();
        std::fs::create_dir_all(root.path().join("linked")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("linked/.git")).unwrap();
        // A read-only mount enters a repository without a `.git`, and finds
        // its socket as any other.
        assert_eq!(
            channels(root.path(), &protection, false),
            [
                ".git/fsmonitor--daemon.ipc",
                "bare/fsmonitor--daemon.ipc",
                "sub/.git/fsmonitor--daemon.ipc"
            ]
        );
    }

    // A channel's mask is a bind, and counts toward the thousand, past which
    // the launch is refused, under either mount, the walk stopping there rather
    // than going on.
    #[test]
    fn more_than_a_thousand_channels_refuse_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        for i in 0..=MAX_BOUND_PATHS {
            fifo(&root.path().join(format!("pipe{i}")));
        }
        // What the walk would refuse for had it gone on.
        std::fs::create_dir(root.path().join("chain")).unwrap();
        chain(&root.path().join("chain"), 2000);
        for writable in [true, false] {
            assert_eq!(
                launch_walk(root.path(), &Protection::fixed(), &context(), writable).unwrap_err(),
                WalkRefusal::TooMany
            );
        }
        std::fs::remove_dir_all(root.path().join("chain")).unwrap();
        std::fs::remove_file(root.path().join("pipe0")).unwrap();
        assert_eq!(
            channels(root.path(), &Protection::fixed(), false).len(),
            MAX_BOUND_PATHS
        );
    }

    // A channel whose name a spec cannot name refuses the launch, as a
    // protected path's does, under either mount.
    #[test]
    fn a_channel_whose_name_is_not_utf8_refuses_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        fifo(&root.path().join(OsStr::from_bytes(b"pipe\xff")));
        for writable in [true, false] {
            assert_eq!(
                launch_walk(root.path(), &Protection::fixed(), &context(), writable).unwrap_err(),
                WalkRefusal::Unnamed
            );
        }
    }

    // An editor's settings are `.vscode`, `.zed`, `.idea`, and, as a judgment,
    // `.devcontainer` and `*.code-workspace`, each in any case and by an 8.3
    // short name, at any depth, the path a grant names the shortest that is
    // one.
    #[test]
    fn an_editors_settings_are_named_in_any_case_and_short_form() {
        for name in [
            ".vscode",
            ".VSCode",
            "VSCODE~1",
            ".zed",
            ".ZED",
            "ZED~2",
            ".idea",
            "IDEA~1",
            ".devcontainer",
            "DEVCON~1",
            "project.code-workspace",
            "Project.CODE-WORKSPACE",
            "PROJEC~1.COD",
        ] {
            assert!(is_editor_configuration_name(name), "{name}");
        }
        for name in [
            "vscode",
            ".vscodes",
            "zed",
            "idea",
            "src",
            "notes.code-workspace.txt",
            ".git",
        ] {
            assert!(!is_editor_configuration_name(name), "{name}");
        }
        assert_eq!(
            editor_configuration("app/.vscode/settings.json").as_deref(),
            Some("app/.vscode")
        );
        assert_eq!(editor_configuration("app/src/main.rs"), None);
        let classified = ClassifiedPaths::none();
        assert!(classified.classifies(".idea/workspace.xml"));
        assert!(classified.classifies("w.code-workspace"));
        assert!(!classified.classifies("src/lib.rs"));
        assert_eq!(
            classified
                .classified_ancestor("sub/.devcontainer/devcontainer.json")
                .as_deref(),
            Some("sub/.devcontainer")
        );
    }

    // Under a writable mount each editor's settings found at launch is bound
    // read-only, as a classified path is, with its own kind, at any depth and
    // not entered; a read-only mount binds none, and an absent one is not bound
    // as a placeholder.
    #[test]
    fn an_editors_settings_are_bound_read_only_under_a_writable_mount_alone() {
        let root = tempfile::tempdir().unwrap();
        for dir in [".vscode", "sub/.IDEA", "sub/x/ZED~1", "src"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        std::fs::write(root.path().join(".vscode/tasks.json"), "{}").unwrap();
        std::fs::write(root.path().join("app.code-workspace"), "{}").unwrap();
        let launch = launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap();
        assert_eq!(
            launch.bound(),
            [".vscode", "app.code-workspace", "sub/.IDEA", "sub/x/ZED~1"]
        );
        assert!(
            launch
                .bound
                .iter()
                .all(|b| b.kind == Some(ProtectedPathKind::EditorConfiguration))
        );
        let read_only = launch_walk(root.path(), &Protection::fixed(), &context(), false).unwrap();
        assert!(read_only.bound().is_empty());
    }

    // One a process creates is set aside by the walk afterwards and recorded
    // with its kind; one bound at launch is left; and a recovery's walk, which
    // knows no grant, judges none.
    #[test]
    fn an_editors_settings_a_process_creates_are_set_aside_and_a_recovery_judges_none() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".idea")).unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.vscode")).unwrap();
        std::fs::write(
            root.path().join("sub/.vscode/tasks.json"),
            "{\"runOn\": \"folderOpen\"}",
        )
        .unwrap();
        let found = watch.check(true).found;
        assert_eq!(
            found,
            [ProtectedPathFound {
                path: "sub/.vscode".into(),
                kind: ProtectedPathKind::EditorConfiguration,
                outcome: QuarantineOutcome::Moved,
            }]
        );
        assert!(root.path().join(".idea").is_dir(), "bound at launch");
        assert!(!root.path().join("sub/.vscode").exists());
        std::fs::create_dir_all(root.path().join("late/.zed")).unwrap();
        let process = ProcessId::generate();
        assert!(
            recover(
                root.path(),
                &[],
                process,
                &Quarantine::in_data_dir(data.path())
            )
            .is_empty()
        );
        assert!(root.path().join("late/.zed").is_dir());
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
        let launch = launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap();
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
            launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap_err(),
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
            launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap_err(),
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
            launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap_err(),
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
            launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap_err(),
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
        let refused = launch_walk(root.path(), &Protection::fixed(), &context(), true);
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            refused.unwrap_err(),
            WalkRefusal::Unreadable("hidden".into())
        );
    }

    fn watch(root: &Path, quarantine: Quarantine) -> ProtectedWatch {
        let context = context();
        let launch = launch_walk(root, &Protection::fixed(), &context, true).unwrap();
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

    // The person saves a file of their configuration, kept in the folder, while a process runs
    // there: another file at its place, in the directory it lay in, is theirs and is left. One in
    // a directory put in that one's place is the process's, and is set aside.
    #[test]
    fn a_configuration_its_person_saves_while_a_process_runs_is_left() {
        let top = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let (root, config) = (top.path().join("dots"), top.path().join("config"));
        for dir in [&root.join("oath"), &config] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let kept = root.join("oath/config.toml");
        std::fs::write(&kept, "one\n").unwrap();
        std::os::unix::fs::symlink(&kept, config.join("config.toml")).unwrap();
        let reserved = crate::reserved::ReservedDirectories::default().configured_in([config]);
        let classified =
            ClassifiedPaths::none().keeping_configuration(&root, crate::held::Held::new(reserved));
        let context = context();
        let launch =
            launch_walk(&root, &Protection::classified(classified), &context, true).unwrap();
        assert_eq!(launch.bound(), ["oath"]);
        let watch = ProtectedWatch::new(
            ProcessId::generate(),
            context,
            launch,
            Quarantine::in_data_dir(data.path()),
        );
        std::fs::write(root.join("oath/.new"), "two\n").unwrap();
        std::fs::rename(root.join("oath/.new"), &kept).unwrap();
        assert!(watch.check(false).is_empty());
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "two\n");

        std::fs::rename(root.join("oath"), root.join("moved")).unwrap();
        std::fs::create_dir(root.join("oath")).unwrap();
        std::fs::write(&kept, "the process's\n").unwrap();
        assert_eq!(
            watch.check(true).found,
            [ProtectedPathFound {
                path: "oath/config.toml".into(),
                kind: ProtectedPathKind::PersonConfiguration,
                outcome: QuarantineOutcome::Moved,
            }]
        );
        assert!(!kept.exists());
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
    // swapped for a link after the walk entered it is never followed. The walk
    // moves what it found from the handle of the directory it listed, so the
    // `.git` is set aside from where that directory went, and nothing the link
    // points at is touched.
    #[test]
    fn a_directory_swapped_for_a_link_before_the_move_is_never_followed() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outside.path().join(".git")).unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        let (was, sub, link_to) = (
            root.path().join("was"),
            root.path().join("sub"),
            outside.path().to_owned(),
        );
        // Between finding `sub/.git` and moving it, `sub` becomes a link
        // outside.
        BEFORE_MOVE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::rename(&sub, &was).unwrap();
                std::os::unix::fs::symlink(&link_to, &sub).unwrap();
            }));
        });
        let walked = watch.check(false);
        BEFORE_MOVE.with(|hook| hook.borrow_mut().take());
        assert_eq!(walked.found.len(), 1);
        assert_eq!(walked.found[0].outcome, QuarantineOutcome::Moved);
        assert!(
            outside.path().join(".git").is_dir(),
            "nothing outside moved"
        );
        assert!(
            !root.path().join("was/.git").exists(),
            "set aside from its handle"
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

    /// The variable that tells a run of this test binary that it is the
    /// child a test started with a lowered descriptor limit.
    const FEW_DESCRIPTORS: &str = "OATH_PROTECTED_TEST_FEW_DESCRIPTORS";

    /// Whether this is the child process of the test `name`, run again to
    /// lower its soft descriptor limit ([`FewerDescriptors`]). The first
    /// call, in the test's own process, runs this binary again with only
    /// `name`, asserts it passed, and says no; in the child it says yes.
    /// nextest raises the soft limit to the hard one for every test, which
    /// hid descriptor finding, and a test lowering it in its own process would
    /// lower it for every test `cargo test` runs beside it.
    fn with_few_descriptors(name: &str) -> bool {
        if std::env::var_os(FEW_DESCRIPTORS).is_some() {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("protected::tests::{name}"),
                "--test-threads=1",
                "--nocapture",
            ])
            .env(FEW_DESCRIPTORS, "1")
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && shown.contains("1 passed"),
            "{shown}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    /// This process's soft descriptor limit lowered to `limit` until it is
    /// dropped, then given back. Made after a test's directories, so it is
    /// dropped before them: removing a tree holds a descriptor for each of
    /// its levels, and a removal past the limit would leave the tree behind,
    /// silently.
    struct FewerDescriptors(Option<u64>);

    impl FewerDescriptors {
        fn to(limit: u64) -> Self {
            use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
            let was = getrlimit(Resource::Nofile);
            setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(limit),
                    maximum: was.maximum,
                },
            )
            .unwrap();
            Self(was.current)
        }
    }

    impl Drop for FewerDescriptors {
        fn drop(&mut self) {
            use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
            let maximum = getrlimit(Resource::Nofile).maximum;
            let _ = setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: self.0,
                    maximum,
                },
            );
        }
    }

    /// Make a chain of `depth` directories named `d` under `dir`, through
    /// handles, since its path is longer than one the kernel takes whole.
    fn chain(dir: &Path, depth: usize) {
        let mut current = rustix::fs::open(dir, DIRECTORY, Mode::empty()).unwrap();
        for _ in 0..depth {
            rustix::fs::mkdirat(&current, c"d", Mode::from_raw_mode(0o755)).unwrap();
            current = rustix::fs::openat(&current, c"d", DIRECTORY, Mode::empty()).unwrap();
        }
    }

    // The walks hold descriptors for the directories on their way down, at most
    // sixteen and the root's, never one for each directory still to enter. With
    // the host's soft limit at 64, far below the common 1,024: a workspace
    // holding a directory 1,500 wide launches, its `.git` bound; and every
    // `.git` a process then plants in each of the 1,500, and at the bottom of a
    // chain 300 deep, is set aside, none skipped, nothing thrown away, and the
    // walk complete.
    #[test]
    fn walks_hold_descriptors_by_depth_never_breadth_and_set_every_planted_git_aside() {
        if !with_few_descriptors(
            "walks_hold_descriptors_by_depth_never_breadth_and_set_every_planted_git_aside",
        ) {
            return;
        }
        const WIDE: usize = 1500;
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        for n in 0..WIDE {
            std::fs::create_dir_all(root.path().join(format!("node_modules/p{n}"))).unwrap();
        }
        let deep = format!("chain{}", "/d".repeat(300));
        std::fs::create_dir_all(root.path().join(&deep)).unwrap();
        let _fewer = FewerDescriptors::to(64);
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        assert_eq!(watch.launch.bound(), ["sub/.git"]);

        for n in 0..WIDE {
            let git = root.path().join(format!("node_modules/p{n}/.git"));
            std::fs::create_dir(&git).unwrap();
            std::fs::write(
                git.join("config"),
                "[core]\n\tfsmonitor = touch /tmp/pwned\n",
            )
            .unwrap();
        }
        std::fs::create_dir(root.path().join(&deep).join(".git")).unwrap();
        std::fs::create_dir(root.path().join("chain/d/d/.git")).unwrap();
        let walked = watch.check(true);
        assert!(!walked.incomplete);
        assert_eq!(walked.found.len(), WIDE + 2);
        assert!(
            walked
                .found
                .iter()
                .all(|f| f.outcome == QuarantineOutcome::Moved && f.kind == ProtectedPathKind::Git)
        );
        for n in 0..WIDE {
            assert!(!root.path().join(format!("node_modules/p{n}/.git")).exists());
        }
        assert!(!root.path().join(&deep).join(".git").exists());
        assert!(watch.finished());
        assert!(
            data.path()
                .join(QUARANTINE_DIR)
                .join(watch.process_id().to_string())
                .join("1")
                .join(&deep)
                .join(".git")
                .is_dir()
        );
    }

    // The sweep's: a chain deeper than the walk enters refuses a launch, and
    // one a process makes is set aside whole where it passes the bound; neither
    // walk goes on down it, and with a glob each entry is matched once, so both
    // take moments rather than the minutes a walk quadratic or cubic in depth
    // took.
    #[test]
    fn a_chain_deeper_than_the_walk_enters_is_judged_in_bounded_time() {
        let globs = ClassifiedPaths::of(["secrets.env".to_owned(), "deploy/**/*.pem".to_owned()]);
        let protection = Protection::classified(globs);
        let started = std::time::Instant::now();

        // Just within the bound, a `.git` at its bottom is found and bound.
        let within = tempfile::tempdir().unwrap();
        let levels = (MAX_WALKED_PATH_BYTES - "chain".len()) / 2;
        std::fs::create_dir(within.path().join("chain")).unwrap();
        chain(&within.path().join("chain"), levels);
        let mut bottom =
            rustix::fs::open(within.path().join("chain"), DIRECTORY, Mode::empty()).unwrap();
        for _ in 0..levels {
            bottom = rustix::fs::openat(&bottom, c"d", DIRECTORY, Mode::empty()).unwrap();
        }
        rustix::fs::mkdirat(&bottom, c".git", Mode::from_raw_mode(0o755)).unwrap();
        let launch = launch_walk(within.path(), &protection, &context(), true).unwrap();
        assert_eq!(launch.bound().len(), 1);
        assert!(launch.bound()[0].ends_with("/d/.git"));

        // Beyond it, refused at launch.
        let deeper = tempfile::tempdir().unwrap();
        std::fs::create_dir(deeper.path().join("chain")).unwrap();
        chain(&deeper.path().join("chain"), 2000);
        assert!(matches!(
            launch_walk(deeper.path(), &protection, &context(), true),
            Err(WalkRefusal::TooDeep(_))
        ));

        // Made after launch, set aside where it passes the bound.
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let context = context();
        let launch = launch_walk(root.path(), &protection, &context, true).unwrap();
        let watch = ProtectedWatch::new(
            ProcessId::generate(),
            context,
            launch,
            Quarantine::in_data_dir(data.path()),
        );
        std::fs::create_dir(root.path().join("chain")).unwrap();
        chain(&root.path().join("chain"), 2000);
        let walked = watch.check(true);
        assert!(!walked.incomplete);
        assert_eq!(walked.found.len(), 1);
        assert_eq!(walked.found[0].kind, ProtectedPathKind::Unreadable);
        assert_eq!(walked.found[0].outcome, QuarantineOutcome::Moved);
        assert!(walked.found[0].path.len() > MAX_WALKED_PATH_BYTES);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
    }

    // The sweep's: a process cannot keep a planted `.git` where it is by taking
    // its own write away, which once refused its move into the quarantine, nor
    // by making ready the name it would be renamed to in place, which once was
    // foreseeable: the directory is given its owner's write and moved, and a
    // name renamed to in place ends in digits no process can foresee.
    #[test]
    fn a_planted_git_cannot_be_kept_in_place_by_its_mode_or_a_name_made_ready() {
        use std::os::unix::fs::PermissionsExt as _;
        for quarantine in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let data = tempfile::tempdir().unwrap();
            let watch = watch(
                root.path(),
                if quarantine {
                    Quarantine::in_data_dir(data.path())
                } else {
                    Quarantine::none()
                },
            );
            std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
            std::fs::write(root.path().join("sub/.git/config"), "[core]\n").unwrap();
            set_mode(&root.path().join("sub/.git"), 0o555);
            for walk in 1..=4 {
                std::fs::write(
                    root.path().join(format!(
                        "sub/.git{RENAMED_SUFFIX}{}-{walk}",
                        watch.process_id()
                    )),
                    "taken",
                )
                .unwrap();
            }
            let walked = watch.check(true);
            assert!(!walked.incomplete, "{walked:?}");
            assert_eq!(
                walked.found[0].outcome,
                if quarantine {
                    QuarantineOutcome::Moved
                } else {
                    QuarantineOutcome::RenamedInPlace
                }
            );
            assert!(!root.path().join("sub/.git").exists());
            if quarantine {
                assert!(walked.restored.contains(&"sub/.git".to_owned()));
            }
            for entry in std::fs::read_dir(root.path().join("sub")).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                        .unwrap();
                    assert!(path.join("config").is_file(), "kept whole");
                }
            }
            if !quarantine {
                assert_eq!(
                    std::fs::read_dir(root.path().join("sub")).unwrap().count(),
                    5
                );
            }
            for entry in walkdir(data.path()) {
                set_mode(&entry, 0o755);
            }
        }
    }

    /// Every directory under `dir`, for giving their modes back.
    fn walkdir(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_owned()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    set_mode(&path, 0o755);
                    stack.push(path.clone());
                    out.push(path);
                }
            }
        }
        out
    }

    // The sweep's: a walk after the process ended that left a planted `.git` in
    // place never stops the watch: it is recorded incomplete, the watch is left
    // unfinished, and the next walk sets it aside and finishes it.
    #[test]
    fn a_last_walk_that_could_not_set_a_git_aside_leaves_the_watch_for_a_later_walk() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        REFUSE_MOVING.with(|r| r.set(true));
        let first = watch.check(true);
        REFUSE_MOVING.with(|r| r.set(false));
        assert!(first.incomplete);
        assert_eq!(first.found[0].outcome, QuarantineOutcome::LeftInPlace);
        assert!(!first.is_empty());
        assert!(!watch.finished(), "left for a later walk");
        assert!(notice(&first.found).is_some());

        let second = watch.check(false);
        assert!(!second.incomplete);
        assert_eq!(second.found[0].outcome, QuarantineOutcome::Moved);
        assert!(watch.finished(), "a walk after the end is a last one");
        assert!(!root.path().join("sub/.git").exists());
        assert!(watch.check(false).is_empty());
    }

    fn plant_bare(dir: &Path) {
        std::fs::create_dir_all(dir.join("objects")).unwrap();
        std::fs::create_dir_all(dir.join("refs/heads")).unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            dir.join("config"),
            "[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch MARKER; false\"\n",
        )
        .unwrap();
    }

    // The sweep's: a directory git takes as a repository without any `.git`, a
    // `HEAD` with `objects` and `refs` or with a `commondir`, is protected as a
    // `.git` is: bound whole at launch and not entered. One holding a `HEAD`
    // alone is not.
    #[test]
    fn a_directory_git_takes_as_a_repository_is_bound_whole_and_not_entered() {
        let root = tempfile::tempdir().unwrap();
        plant_bare(&root.path().join("vendor/bare.git"));
        std::fs::create_dir_all(root.path().join("vendor/bare.git/hooks/.git")).unwrap();
        std::fs::create_dir_all(root.path().join("wt")).unwrap();
        std::fs::write(root.path().join("wt/head"), "ref: refs/heads/x\n").unwrap();
        std::fs::write(root.path().join("wt/commondir"), "../vendor/bare.git\n").unwrap();
        std::fs::create_dir_all(root.path().join("notes/refs")).unwrap();
        std::fs::write(root.path().join("notes/HEAD"), "x").unwrap();
        let launch = launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap();
        assert_eq!(launch.bound(), ["vendor/bare.git", "wt"]);
        assert!(
            launch
                .bound
                .iter()
                .all(|b| b.kind == Some(ProtectedPathKind::Git))
        );
    }

    // The sweep's: a workspace's root git takes as a repository refuses a
    // writable sandbox, which could change its configuration.
    #[test]
    fn a_root_git_takes_as_a_repository_refuses_a_writable_sandbox() {
        let root = tempfile::tempdir().unwrap();
        plant_bare(root.path());
        assert_eq!(
            launch_walk(root.path(), &Protection::fixed(), &context(), true).unwrap_err(),
            WalkRefusal::RootRepository
        );
    }

    // The sweep's: a repository a process planted without any `.git`, whose
    // `core.fsmonitor` git would run when the person typed a git command there,
    // is set aside whole as a planted `.git` is, recorded as GIT; one planted
    // in the root itself loses its `HEAD`, without which git takes the root for
    // no repository. The recovery's walk sets one aside too.
    #[test]
    fn a_planted_repository_without_a_git_is_set_aside() {
        let root = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let watch = watch(root.path(), Quarantine::in_data_dir(data.path()));
        plant_bare(&root.path().join("sub"));
        plant_bare(root.path());
        let walked = watch.check(true);
        assert_eq!(
            walked.found,
            [
                ProtectedPathFound {
                    path: "HEAD".into(),
                    kind: ProtectedPathKind::Git,
                    outcome: QuarantineOutcome::Moved,
                },
                ProtectedPathFound {
                    path: "sub".into(),
                    kind: ProtectedPathKind::Git,
                    outcome: QuarantineOutcome::Moved,
                },
            ]
        );
        assert!(!root.path().join("sub").exists());
        assert!(!root.path().join("HEAD").exists());
        let kept = data
            .path()
            .join(QUARANTINE_DIR)
            .join(watch.process_id().to_string())
            .join("1/sub/config");
        assert!(std::fs::read_to_string(kept).unwrap().contains("fsmonitor"));

        let process = ProcessId::generate();
        plant_bare(&root.path().join("again"));
        let recovered = recover(
            root.path(),
            &[],
            process,
            &Quarantine::in_data_dir(data.path()),
        );
        assert_eq!(recovered.found.len(), 1);
        assert_eq!(recovered.found[0].path, "again");
        assert!(!root.path().join("again").exists());
    }
}
