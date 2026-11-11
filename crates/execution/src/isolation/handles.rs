//! A workspace reached through directory handles
//! (carried forward).
//!
//! A path is judged before it is written, and something could change between
//! the two: a directory on the way swapped for a link, by a person or by a
//! process still running in a view. Opening each directory on the way with
//! `O_NOFOLLOW`, from the handle of the one before, and then reading,
//! writing, renaming and removing relative to the last one's handle, means a
//! link is refused wherever it stands, never followed. Only the root itself
//! is opened by its path: it is the workspace, and where it is was decided
//! when it was opened.
//!
//! # The resolver
//!
//! The file tools follow a link inside the folder, as `CLAUDE.md ->
//! AGENTS.md` must be followed, and refuse one that leaves it. They do so here,
//! through handles, rather than by asking the kernel to resolve a name and
//! opening that name again ([`Tree::resolve`]): each component opened relative
//! to the handle before it with `O_NOFOLLOW`, a link read with `readlinkat` on
//! its held parent and spliced into what is left to walk, a relative one
//! continuing from that parent, an absolute one translated against the root's
//! own path and continued from the root's handle, `..` stepping back to the
//! directory before and never past the root, at most [`MAX_LINKS`] links in
//! all. A link whose target does not exist is refused, since where it leads
//! cannot be judged. What it returns holds the handle of the deepest directory
//! it reached and the identity of every directory on the way, and a tool reads,
//! writes, creates and removes through that handle after [`Resolved::verify`]
//! has found each of them still where it was, so a process swapping a directory
//! or a file for a link between the resolution and the use turns nothing of the
//! host's outside the folder, and the call fails as a changed precondition.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use oath_core::artifact::ContentDigest;

use super::manifest::{self, FileState};

/// How a directory on the way is opened: as a directory, never through a
/// link.
pub(crate) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// How a file is opened to be read: never through a link, and without
/// blocking, so a FIFO put where a file was opens at once and is then
/// refused on its handle rather than waited on.
pub(crate) const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// How many links one resolution follows: the kernel's own bound on a
/// path's links (`MAXSYMLINKS`), past which a path is refused as one that
/// leaves the folder, as the kernel refuses it.
pub(crate) const MAX_LINKS: usize = 40;

/// The most of one file a check on what stands at a path hashes, the most a
/// change set holds ([`super::MAX_CHANGESET_BYTES`]): a file larger than any
/// change set can carry is found as [`Found::Other`] and [`FileState::Other`],
/// which a publish takes for a conflict, rather than read to its end.
pub(crate) const MAX_HASHED_BYTES: u64 = super::MAX_CHANGESET_BYTES as u64;

/// The prefix of a write's temporary files, which recovery removes.
pub(crate) const TEMPORARY_PREFIX: &str = ".oath-publish.";

/// The names git reads to take a directory for a repository without any
/// `.git`, looked for in each directory a resolution reaches.
const REPOSITORY_NAMES: [&str; 4] = ["HEAD", "objects", "refs", "commondir"];

/// Distinguishes this process's temporary files from one another.
static TEMPORARIES: AtomicU64 = AtomicU64::new(0);

/// What stands at a path, read through handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// Nothing, or a directory on the way is missing.
    Absent,
    /// A directory.
    Directory,
    /// A regular file, its content's hash and its permission bits.
    File {
        /// The content's hash.
        hash: ContentDigest,
        /// Its permission bits.
        mode: u32,
    },
    /// A link, or anything else, at the path or on the way to it.
    Other,
}

/// What a bounded read through handles found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bounded {
    /// Nothing, or a directory on the way is missing or is a file.
    Absent,
    /// A link at the path or on the way, or something that is not a
    /// regular file: never read.
    Other,
    /// A regular file.
    File {
        /// Its size in bytes.
        size: u64,
        /// Its content, when it is within the bound read.
        content: Option<Vec<u8>>,
    },
}

/// How a path in a workspace is reached from its root, through handles: for
/// a publish's judgement of each path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reached {
    /// Through real directories, or not at all because one is missing; what
    /// is at the path, `Absent` when a directory on the way is missing.
    Real(FileState),
    /// Through a regular file standing where a directory is needed, at this
    /// workspace-relative path.
    ThroughFile(String),
    /// Through a link or anything else that is not a directory.
    ThroughOther,
}

/// Why a path did not resolve through handles.
#[derive(Debug)]
pub(crate) enum Unresolved {
    /// An empty path, which names nothing.
    Empty,
    /// It leaves the folder: an absolute path or `..` as given, a link
    /// leading out of the folder or through `..` past its root, a link
    /// whose target does not exist, or more than [`MAX_LINKS`] links.
    Outside,
    /// Something on the way changed while it was walked, or since: a
    /// directory or a file swapped, a link put where a directory was.
    Changed,
    /// The filesystem failed.
    Io(std::io::Error),
}

impl From<rustix::io::Errno> for Unresolved {
    fn from(errno: rustix::io::Errno) -> Self {
        Self::Io(errno.into())
    }
}

/// A workspace's directory, opened once.
#[derive(Debug)]
pub(crate) struct Tree {
    root: OwnedFd,
    /// The path it was opened at, against which an absolute link is
    /// translated, and which a failpoint's subject names.
    path: PathBuf,
}

impl Tree {
    /// Open the workspace at `dir`.
    pub(crate) fn open(dir: &Path) -> std::io::Result<Self> {
        let root = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            root,
            path: dir.to_path_buf(),
        })
    }

    /// The root's handle.
    pub(crate) const fn root(&self) -> &OwnedFd {
        &self.root
    }

    /// The path the root was opened at.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The directory holding `relative` and its last name: each directory
    /// on the way opened without following a link, and made when `create`
    /// and missing. `None` when one is missing and not made. A link or a
    /// file on the way is an error: nothing is reached through it.
    fn parent<'p>(
        &self,
        relative: &'p str,
        create: bool,
    ) -> std::io::Result<Option<(OwnedFd, &'p str)>> {
        let (dirs, leaf) = match relative.rsplit_once('/') {
            Some((dirs, leaf)) => (Some(dirs), leaf),
            None => (None, relative),
        };
        let mut current = rustix::fs::openat(&self.root, ".", DIRECTORY, Mode::empty())?;
        for name in dirs.into_iter().flat_map(|d| d.split('/')) {
            match rustix::fs::openat(&current, name, DIRECTORY, Mode::empty()) {
                Ok(next) => current = next,
                Err(rustix::io::Errno::NOENT) if create => {
                    rustix::fs::mkdirat(&current, name, Mode::from_raw_mode(0o777))?;
                    current = rustix::fs::openat(&current, name, DIRECTORY, Mode::empty())?;
                }
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(Some((current, leaf)))
    }

    /// The directory at `relative`, reached through real directories
    /// alone, each opened without following a link: `None` when one on the
    /// way, or it, is missing, a link or no directory.
    pub(crate) fn directory(&self, relative: &str) -> std::io::Result<Option<OwnedFd>> {
        let mut current = rustix::fs::openat(&self.root, ".", DIRECTORY, Mode::empty())?;
        for name in relative.split('/').filter(|name| !name.is_empty()) {
            match rustix::fs::openat(&current, name, DIRECTORY, Mode::empty()) {
                Ok(next) => current = next,
                Err(
                    rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR,
                ) => return Ok(None),
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(Some(current))
    }

    /// What stands at `relative`, a link anywhere on the way counted as
    /// [`Found::Other`]. A regular file is hashed from a handle opened
    /// without following a link and without blocking, judged a regular
    /// file on the handle, and read at most to its size when opened; one
    /// larger than [`MAX_HASHED_BYTES`] is [`Found::Other`], never read.
    pub(crate) fn find(&self, relative: &str) -> std::io::Result<Found> {
        let parent = match self.parent(relative, false) {
            Ok(Some(parent)) => parent,
            Ok(None) => return Ok(Found::Absent),
            Err(error) if refused_on_the_way(&error) => return Ok(Found::Other),
            Err(error) => return Err(error),
        };
        let (dir, leaf) = parent;
        let stat = match rustix::fs::statat(&dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => return Ok(Found::Absent),
            Err(errno) => return Err(errno.into()),
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => Ok(Found::Directory),
            FileType::RegularFile => match hash_leaf(&dir, OsStr::new(leaf))? {
                Some((hash, mode, _)) => Ok(Found::File { hash, mode }),
                None => Ok(Found::Other),
            },
            _ => Ok(Found::Other),
        }
    }

    /// How `relative` is reached from the root, and what is there, through
    /// handles: each directory on the way opened without following a link,
    /// what stands where a directory is needed judged without following
    /// it, and a file hashed as [`Tree::find`] hashes one.
    pub(crate) fn reach(&self, relative: &str) -> std::io::Result<Reached> {
        let mut components: Vec<&str> = relative.split('/').collect();
        let leaf = components.pop().unwrap_or_default();
        let mut current = rustix::fs::openat(&self.root, ".", DIRECTORY, Mode::empty())?;
        let mut walked: Vec<&str> = Vec::new();
        for name in components {
            walked.push(name);
            match rustix::fs::openat(&current, name, DIRECTORY, Mode::empty()) {
                Ok(next) => current = next,
                Err(rustix::io::Errno::NOENT) => return Ok(Reached::Real(FileState::Absent)),
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    return match rustix::fs::statat(&current, name, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(stat)
                            if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile =>
                        {
                            Ok(Reached::ThroughFile(walked.join("/")))
                        }
                        Ok(_) => Ok(Reached::ThroughOther),
                        Err(rustix::io::Errno::NOENT) => Ok(Reached::Real(FileState::Absent)),
                        Err(errno) => Err(errno.into()),
                    };
                }
                Err(errno) => return Err(errno.into()),
            }
        }
        let stat = match rustix::fs::statat(&current, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => return Ok(Reached::Real(FileState::Absent)),
            Err(errno) => return Err(errno.into()),
        };
        Ok(Reached::Real(match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => FileState::Directory,
            FileType::RegularFile => match hash_leaf(&current, OsStr::new(leaf))? {
                Some((hash, mode, _)) => FileState::File {
                    hash,
                    executable: mode & 0o111 != 0,
                },
                None => FileState::Other,
            },
            _ => FileState::Other,
        }))
    }

    /// The content of the regular file at `relative` and its permission
    /// bits, read from one handle opened without following a link and
    /// without blocking, at most `limit` bytes of it, or `None` when
    /// nothing is there. A link at the path or on the way, anything there
    /// that is not a regular file, and a file larger than `limit` are
    /// errors, never followed or read past the bound.
    pub(crate) fn read(
        &self,
        relative: &str,
        limit: u64,
    ) -> std::io::Result<Option<(Vec<u8>, u32)>> {
        let Some((dir, leaf)) = self.parent(relative, false)? else {
            return Ok(None);
        };
        let file = match rustix::fs::openat(&dir, leaf, READ, Mode::empty()) {
            Ok(file) => file,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(errno.into()),
        };
        let stat = rustix::fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(std::io::Error::other(format!(
                "{relative} is not a regular file"
            )));
        }
        let too_large = || {
            std::io::Error::other(format!(
                "{relative} is larger than the {limit} bytes it may be read to"
            ))
        };
        let mut bytes = Vec::new();
        std::fs::File::from(file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(too_large());
        }
        Ok(Some((bytes, stat.st_mode & 0o7777)))
    }

    /// The regular file at `relative`, read through handles, at most
    /// `limit` bytes of it: its size, and its content when it is no larger
    /// than `limit`. Nothing is followed: a link at the path, or anything
    /// there that is not a regular file, is [`Bounded::Other`]; a directory
    /// on the way that is missing, a link or not a directory, finds nothing,
    /// [`Bounded::Absent`], since no file is reached through it.
    pub(crate) fn read_bounded(&self, relative: &str, limit: u64) -> std::io::Result<Bounded> {
        let (dir, leaf) = match self.parent(relative, false) {
            Ok(Some(parent)) => parent,
            Ok(None) => return Ok(Bounded::Absent),
            Err(error) if refused_on_the_way(&error) => return Ok(Bounded::Absent),
            Err(error) => return Err(error),
        };
        let file = match rustix::fs::openat(
            &dir,
            leaf,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => file,
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {
                return Ok(Bounded::Absent);
            }
            Err(rustix::io::Errno::LOOP) => return Ok(Bounded::Other),
            Err(errno) => return Err(errno.into()),
        };
        let stat = rustix::fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Ok(Bounded::Other);
        }
        let size = u64::try_from(stat.st_size).unwrap_or(0);
        if size > limit {
            return Ok(Bounded::File {
                size,
                content: None,
            });
        }
        // Read at most one byte past the bound, so a file that grew since
        // its size was taken is never read whole past it.
        let mut bytes = Vec::new();
        std::fs::File::from(file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let read = bytes.len() as u64;
        if read > limit {
            return Ok(Bounded::File {
                size: read,
                content: None,
            });
        }
        Ok(Bounded::File {
            size: read,
            content: Some(bytes),
        })
    }

    /// Replace the file at `relative` with `content`, written to a temporary
    /// file in the same directory, given `mode`'s bits, and renamed over it
    /// once `ready` has looked again at what is there and accepted it, so the
    /// file is always either old or new and is never replaced unseen. The
    /// directories on the way are made where missing, never through a link.
    /// The directory is synchronized after the rename, so a recorded write
    /// survives a power loss.
    pub(crate) fn write_replacing(
        &self,
        relative: &str,
        content: &[u8],
        mode: impl FnOnce(u32) -> u32,
        ready: impl FnOnce(&Found) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let Some((dir, leaf)) = self.parent(relative, true)? else {
            return Err(std::io::Error::other("a directory could not be made"));
        };
        let (temporary, file) = create_temporary(&dir)?;
        let result = (|| {
            let mut file = std::fs::File::from(file);
            file.write_all(content)?;
            file.sync_all()?;
            let created = rustix::fs::fstat(&file)?.st_mode & 0o7777;
            rustix::fs::fchmod(&file, Mode::from_raw_mode(mode(created)))?;
            ready(&self.find(relative)?)?;
            rustix::fs::renameat(&dir, temporary.as_str(), &dir, leaf)?;
            rustix::fs::fsync(&dir)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = rustix::fs::unlinkat(&dir, temporary.as_str(), AtFlags::empty());
        }
        result
    }

    /// Remove the file at `relative` once `ready` has looked again at what is
    /// there and accepted it. Gone already, or gone with a directory on the
    /// way, is done.
    pub(crate) fn remove_file(
        &self,
        relative: &str,
        ready: impl FnOnce(&Found) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let found = self.find(relative)?;
        if found == Found::Absent {
            return Ok(());
        }
        ready(&found)?;
        let Some((dir, leaf)) = self.parent(relative, false)? else {
            return Ok(());
        };
        match rustix::fs::unlinkat(&dir, leaf, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(errno) => Err(errno.into()),
        }
    }

    /// Remove the directory at `relative` and the directories in it,
    /// refusing anything else: a file still in it is not this change set's
    /// to remove.
    pub(crate) fn remove_empty_dirs(&self, relative: &str) -> std::io::Result<()> {
        let Some((dir, leaf)) = self.parent(relative, false)? else {
            return Ok(());
        };
        remove_empty_dir(&dir, leaf)
    }

    /// Remove the temporary files a crashed write left in the directories
    /// holding `paths`. Only regular files with this module's prefix are
    /// removed, and a failure is only logged.
    pub(crate) fn remove_temporaries<'p>(&self, paths: impl Iterator<Item = &'p str>) {
        self.each_temporary(paths, |dir, name, _| {
            if let Err(error) = rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
                tracing::warn!(%error, "a publish's temporary file could not be removed");
            }
        });
    }

    /// The temporary files a crashed write left in the directories holding
    /// `paths`, each by its path under the root, changing nothing.
    pub(crate) fn temporaries<'p>(&self, paths: impl Iterator<Item = &'p str>) -> Vec<String> {
        let mut found = Vec::new();
        self.each_temporary(paths, |_, name, parent| {
            found.push(if parent.is_empty() {
                name.to_owned()
            } else {
                format!("{parent}/{name}")
            });
        });
        found
    }

    /// Call `each` with every regular file with this module's prefix in the
    /// directories holding `paths`, once a directory, reached through
    /// handles as any other path is: its directory, its name, and its
    /// directory's path under the root.
    fn each_temporary<'p>(
        &self,
        paths: impl Iterator<Item = &'p str>,
        mut each: impl FnMut(&OwnedFd, &str, &str),
    ) {
        let mut seen = std::collections::BTreeSet::new();
        for path in paths {
            let parent = path.rsplit_once('/').map_or("", |(dirs, _)| dirs);
            if !seen.insert(parent.to_owned()) {
                continue;
            }
            // The directory itself: the root, or the one `parent` names,
            // reached as any other is.
            let opened = if parent.is_empty() {
                rustix::fs::openat(&self.root, ".", DIRECTORY, Mode::empty())
                    .map(Some)
                    .map_err(std::io::Error::from)
            } else {
                self.parent(&format!("{parent}/."), false)
                    .map(|found| found.map(|(dir, _)| dir))
            };
            let Ok(Some(dir)) = opened else {
                continue;
            };
            let Ok(entries) = rustix::fs::Dir::read_from(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with(TEMPORARY_PREFIX) {
                    continue;
                }
                let regular = rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile);
                if regular {
                    each(&dir, &name, parent);
                }
            }
        }
    }
}

/// A path resolved through handles: the deepest directory the resolution
/// reached, held, the identity of every directory from the root to it, and what
/// follows it, which does not exist or is no directory.
#[derive(Debug)]
pub(crate) struct Resolved<'t> {
    tree: &'t Tree,
    /// The deepest directory reached: the one holding the leaf, or the
    /// target itself when the path names a directory.
    last: OwnedFd,
    /// The directories from the root to `last`, each by its name in the one
    /// before, as the walk reached them: the resolved path's directories.
    names: Vec<OsString>,
    /// The identity of the root, and of each directory `names` names.
    identities: Vec<(u64, u64)>,
    /// For the root and each directory `names` names, which of git's
    /// repository names ([`REPOSITORY_NAMES`]) stood in it when it was
    /// reached, a bit each.
    repository: Vec<u8>,
    /// What follows `last`: empty when the path names `last` itself; the
    /// leaf alone; or directories that do not exist and the leaf.
    tail: Vec<OsString>,
    /// Whether the first of `tail` stands and is no directory, with more
    /// after it, so nothing past it can be reached.
    blocked: bool,
    /// The leaf's type and identity when it stood at the resolution, the
    /// tail being the leaf alone.
    leaf: Option<(FileType, (u64, u64))>,
    /// How many names the leaf had then: a secret file's other names are
    /// secret too.
    leaf_links: u64,
}

impl Tree {
    /// Resolve the workspace-relative `relative` through handles, following
    /// a link inside the folder and refusing one that leaves it (and the module
    /// documentation). The path need not exist.
    pub(crate) fn resolve(&self, relative: &str) -> Result<Resolved<'_>, Unresolved> {
        if relative.is_empty() {
            return Err(Unresolved::Empty);
        }
        // Each component still to walk, with whether a link's target gave
        // it: a link's target must exist whole, as `canonicalize` once
        // required, and a name given by the caller need not.
        let mut queue: VecDeque<(OsString, bool)> = VecDeque::new();
        for component in Path::new(relative).components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) => queue.push_back((name.to_owned(), false)),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(Unresolved::Outside);
                }
            }
        }
        let mut last = rustix::fs::openat(&self.root, c".", DIRECTORY, Mode::empty())?;
        let mut names: Vec<OsString> = Vec::new();
        let mut identities = vec![identity(&rustix::fs::fstat(&last)?)];
        let mut repository = vec![repository_names(&last)];
        let mut tail: Vec<OsString> = Vec::new();
        let mut blocked = false;
        let mut leaf = None;
        let mut leaf_links = 0;
        let mut links = 0;
        while let Some((name, from_link)) = queue.pop_front() {
            if !tail.is_empty() {
                // Past something missing: only a name the caller gave
                // follows, since a link's target is walked whole before any
                // name after it, and one of its own that is missing is
                // refused where it is met.
                debug_assert!(!from_link, "a link's target is walked first");
                tail.push(name);
                continue;
            }
            if name == ".." {
                // Only a link's target says `..`: a step back to the
                // directory before, checked to be the one the walk came
                // through, and never past the root.
                if names.pop().is_none() {
                    return Err(Unresolved::Outside);
                }
                identities.pop();
                repository.pop();
                #[cfg(test)]
                tests::before_step(&name);
                let up = rustix::fs::openat(&last, c"..", DIRECTORY, Mode::empty())?;
                if Some(&identity(&rustix::fs::fstat(&up)?)) != identities.last() {
                    return Err(Unresolved::Changed);
                }
                last = up;
                continue;
            }
            let stat = match rustix::fs::statat(&last, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
            {
                Ok(stat) => stat,
                Err(rustix::io::Errno::NOENT) => {
                    // A link's target that does not exist cannot be judged,
                    // and is refused rather than written through.
                    if from_link {
                        return Err(Unresolved::Outside);
                    }
                    tail.push(name);
                    continue;
                }
                Err(errno) => return Err(errno.into()),
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    #[cfg(test)]
                    tests::before_step(&name);
                    let next =
                        match rustix::fs::openat(&last, name.as_os_str(), DIRECTORY, Mode::empty())
                        {
                            Ok(next) => next,
                            Err(
                                rustix::io::Errno::LOOP
                                | rustix::io::Errno::NOTDIR
                                | rustix::io::Errno::NOENT,
                            ) => return Err(Unresolved::Changed),
                            Err(errno) => return Err(errno.into()),
                        };
                    let reached = identity(&rustix::fs::fstat(&next)?);
                    if reached != identity(&stat) {
                        return Err(Unresolved::Changed);
                    }
                    names.push(name);
                    identities.push(reached);
                    repository.push(repository_names(&next));
                    last = next;
                }
                FileType::Symlink => {
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(Unresolved::Outside);
                    }
                    let target = match rustix::fs::readlinkat(&last, name.as_os_str(), Vec::new()) {
                        Ok(target) => PathBuf::from(OsString::from_vec(target.into_bytes())),
                        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => {
                            return Err(Unresolved::Changed);
                        }
                        Err(errno) => return Err(errno.into()),
                    };
                    let mut spliced: Vec<(OsString, bool)> = Vec::new();
                    let rest = if target.is_absolute() {
                        // Translated against the root's own path, and
                        // continued from the root's handle; a spelling of
                        // the root through another link is found by asking
                        // the system where the target is, which only
                        // proposes a path walked again here.
                        let inside = target
                            .strip_prefix(&self.path)
                            .map(Path::to_path_buf)
                            .ok()
                            .or_else(|| {
                                let canonical = std::fs::canonicalize(&target).ok()?;
                                canonical
                                    .strip_prefix(&self.path)
                                    .ok()
                                    .map(Path::to_path_buf)
                            })
                            .ok_or(Unresolved::Outside)?;
                        last = rustix::fs::openat(&self.root, c".", DIRECTORY, Mode::empty())?;
                        names.clear();
                        identities.truncate(1);
                        repository.truncate(1);
                        inside
                    } else {
                        target
                    };
                    for component in rest.components() {
                        match component {
                            Component::CurDir => {}
                            Component::Normal(part) => spliced.push((part.to_owned(), true)),
                            Component::ParentDir => spliced.push((OsString::from(".."), true)),
                            Component::RootDir | Component::Prefix(_) => {
                                return Err(Unresolved::Outside);
                            }
                        }
                    }
                    for item in spliced.into_iter().rev() {
                        queue.push_front(item);
                    }
                }
                file_type => {
                    if !queue.is_empty() {
                        // Something that is no directory stands on the way.
                        // A link's target through it does not exist.
                        if queue.iter().any(|(_, from_link)| *from_link) {
                            return Err(Unresolved::Outside);
                        }
                        blocked = true;
                        tail.push(name);
                        tail.extend(queue.drain(..).map(|(name, _)| name));
                        break;
                    }
                    leaf = Some((file_type, identity(&stat)));
                    #[allow(clippy::useless_conversion)]
                    {
                        leaf_links = u64::from(stat.st_nlink);
                    }
                    tail.push(name);
                }
            }
        }
        Ok(Resolved {
            tree: self,
            last,
            names,
            identities,
            repository,
            tail,
            blocked,
            leaf,
            leaf_links,
        })
    }

    /// The subject a failpoint at `relative` in this tree names: `what`,
    /// then the path it stands at on the host, so a test tells its own reach
    /// from another's in the same process.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn subject(&self, what: &str, relative: &Path) -> String {
        format!("{what} {}", self.path.join(relative).display())
    }
}

impl Resolved<'_> {
    /// The resolved workspace-relative path, `/`-separated, empty for the
    /// root itself: what a dispatch mark names as a write's target.
    pub(crate) fn relative(&self) -> String {
        self.names
            .iter()
            .chain(&self.tail)
            .map(|name| name.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Whether the path names a directory that stands, the root included.
    pub(crate) const fn is_directory(&self) -> bool {
        self.tail.is_empty()
    }

    /// Whether something that is no directory stands on the way, so nothing
    /// past it can be reached.
    pub(crate) const fn blocked(&self) -> bool {
        self.blocked
    }

    /// Whether something stood at the path when it was resolved.
    pub(crate) const fn exists(&self) -> bool {
        self.tail.is_empty() || self.leaf.is_some()
    }

    /// The type of what stood at the path, when it is no directory.
    pub(crate) fn leaf_type(&self) -> Option<FileType> {
        self.leaf.map(|(file_type, _)| file_type)
    }

    /// The identity of the regular file that stood at the path, when one
    /// did.
    pub(crate) fn regular_file(&self) -> Option<(u64, u64)> {
        match self.leaf {
            Some((FileType::RegularFile, identity)) => Some(identity),
            _ => None,
        }
    }

    /// The identity of the regular file that stood at the path, when it
    /// has more than one name: the file whose other names a secret one may
    /// be.
    pub(crate) fn linked_file(&self) -> Option<(u64, u64)> {
        match self.leaf {
            Some((FileType::RegularFile, identity)) if self.leaf_links > 1 => Some(identity),
            _ => None,
        }
    }

    /// The directory the path names, held, when it names one.
    pub(crate) fn directory(&self) -> Option<&OwnedFd> {
        self.tail.is_empty().then_some(&self.last)
    }

    /// The host's own path of what the path names, for a caller that hands
    /// it on by name, such as a process's working directory, which the
    /// sandbox resolves in its own namespace.
    pub(crate) fn host_path(&self) -> PathBuf {
        let mut path = self.tree.path.clone();
        path.extend(self.names.iter().chain(&self.tail));
        path
    }

    /// The subject of a failpoint reached for this path.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn subject(&self, what: &str) -> String {
        let mut relative = PathBuf::new();
        relative.extend(self.names.iter().chain(&self.tail));
        self.tree.subject(what, &relative)
    }

    /// The leaf's name in [`Self::last`], when the path names something
    /// other than a directory that stands and nothing on the way is
    /// missing.
    fn leaf_name(&self) -> Option<&OsStr> {
        match self.tail.as_slice() {
            [leaf] if !self.blocked => Some(leaf.as_os_str()),
            _ => None,
        }
    }

    /// Whether the path names a regular file that is a repository's
    /// configuration ([`repository_configuration`]), judged from the
    /// directory the resolution reached and what its walk found in it.
    pub(crate) fn repository_configuration(&self) -> bool {
        let Some(leaf) = self.leaf_name() else {
            return false;
        };
        self.regular_file().is_some()
            && leaf
                .to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("config"))
            && (self
                .names
                .last()
                .and_then(|name| name.to_str())
                .is_some_and(oath_core::workspace::is_git_name)
                || holds_repository(self.repository.last().copied().unwrap_or(0)))
    }

    /// The first directory, relative to the root (`.` for the root itself),
    /// that writing the path would leave a directory git takes as a
    /// repository while changing something within it, judged from what this
    /// resolution's walk found in each directory it reached, and from the
    /// path itself where a directory does not exist yet: a `HEAD`, with
    /// `objects` and `refs`, or with a `commondir`. `None` when there is none.
    pub(crate) fn repository_written(&self) -> Option<String> {
        let components: Vec<String> = self
            .names
            .iter()
            .chain(&self.tail)
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        let mut written = std::collections::HashSet::new();
        for end in 1..=components.len() {
            written.insert(components[..end].join("/"));
        }
        (0..components.len()).find_map(|depth| {
            let directory = components[..depth].join("/");
            let found = self.repository.get(depth).copied().unwrap_or(0);
            let present = |index: usize| {
                let name = REPOSITORY_NAMES[index];
                let relative = if directory.is_empty() {
                    name.to_owned()
                } else {
                    format!("{directory}/{name}")
                };
                found & (1 << index) != 0 || written.contains(&relative)
            };
            let holds = present(0) && ((present(1) && present(2)) || present(3));
            holds.then(|| {
                if directory.is_empty() {
                    ".".to_owned()
                } else {
                    directory
                }
            })
        })
    }

    /// Look again at every directory on the way, and at the leaf: each
    /// directory still the one the resolution reached at its name, opened
    /// from the root without following a link, and the leaf still what it
    /// was, or still absent. Called after the failpoint `file.resolved` and
    /// immediately before a tool uses the path, so a swap since the
    /// resolution fails the call as a changed precondition.
    pub(crate) fn verify(&self) -> Result<(), Unresolved> {
        let mut current = rustix::fs::openat(&self.tree.root, c".", DIRECTORY, Mode::empty())?;
        for (name, expected) in self.names.iter().zip(&self.identities[1..]) {
            current = match rustix::fs::openat(&current, name.as_os_str(), DIRECTORY, Mode::empty())
            {
                Ok(next) => next,
                Err(
                    rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::NOENT,
                ) => return Err(Unresolved::Changed),
                Err(errno) => return Err(errno.into()),
            };
            if identity(&rustix::fs::fstat(&current)?) != *expected {
                return Err(Unresolved::Changed);
            }
        }
        let Some(first) = self.tail.first() else {
            return Ok(());
        };
        let now = match rustix::fs::statat(&self.last, first.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
        {
            Ok(stat) => Some((FileType::from_raw_mode(stat.st_mode), identity(&stat))),
            Err(rustix::io::Errno::NOENT) => None,
            Err(errno) => return Err(errno.into()),
        };
        // What stood at the leaf, or nothing where a directory on the way
        // was missing; a path blocked by something that is no directory
        // reaches nothing, and is never used.
        let expected = if self.tail.len() == 1 && !self.blocked {
            self.leaf
        } else {
            None
        };
        if now == expected {
            Ok(())
        } else {
            Err(Unresolved::Changed)
        }
    }

    /// Open the leaf to read it, from its held directory, without following
    /// a link and without blocking: `None` when what stands there is not a
    /// regular file, judged on the handle; refused as changed when it is no
    /// longer what the resolution found. The caller has checked
    /// [`Self::is_directory`] and [`Self::exists`].
    pub(crate) fn open_read(
        &self,
    ) -> Result<Option<(std::fs::File, rustix::fs::Stat)>, Unresolved> {
        let (Some(leaf), Some((_, expected))) = (self.leaf_name(), self.leaf) else {
            return Err(Unresolved::Changed);
        };
        let file = match rustix::fs::openat(&self.last, leaf, READ, Mode::empty()) {
            Ok(file) => file,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOENT) => {
                return Err(Unresolved::Changed);
            }
            // A socket, which cannot be opened.
            Err(rustix::io::Errno::NXIO) => return Ok(None),
            Err(errno) => return Err(errno.into()),
        };
        let stat = rustix::fs::fstat(&file)?;
        if identity(&stat) != expected {
            return Err(Unresolved::Changed);
        }
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Ok(None);
        }
        Ok(Some((std::fs::File::from(file), stat)))
    }

    /// Replace the leaf's content in place with `content`, through a handle
    /// opened from its held directory without following a link, judged on
    /// the handle to be the regular file `read` names, the one a tool read
    /// before: so a file with another hard link is still written in place, as
    /// every name of it shows.
    pub(crate) fn write_in_place(
        &self,
        read: (u64, u64),
        content: &[u8],
    ) -> Result<(), Unresolved> {
        let Some(leaf) = self.leaf_name() else {
            return Err(Unresolved::Changed);
        };
        let file = match rustix::fs::openat(
            &self.last,
            leaf,
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => file,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOENT | rustix::io::Errno::NXIO) => {
                return Err(Unresolved::Changed);
            }
            Err(errno) => return Err(errno.into()),
        };
        let stat = rustix::fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || identity(&stat) != read
        {
            return Err(Unresolved::Changed);
        }
        rustix::fs::ftruncate(&file, 0)?;
        std::fs::File::from(file)
            .write_all(content)
            .map_err(Unresolved::Io)
    }

    /// Make the leaf as a new file holding `content`: each missing directory
    /// on the way made from its parent's handle and opened without following
    /// a link before the next, and the file created exclusively, never
    /// through a link. One that appeared since the resolution is a changed
    /// precondition, never followed.
    pub(crate) fn create(&self, content: &[u8]) -> Result<(), Unresolved> {
        let Some((leaf, directories)) = self.tail.split_last() else {
            return Err(Unresolved::Changed);
        };
        // Something standing at a name the creation makes, a directory on
        // the way or the leaf, refuses it: `mkdirat` and `O_EXCL` find it.
        let mut current: Option<OwnedFd> = None;
        for name in directories {
            let parent = current.as_ref().unwrap_or(&self.last);
            match rustix::fs::mkdirat(parent, name.as_os_str(), Mode::from_raw_mode(0o777)) {
                Ok(()) => {}
                Err(rustix::io::Errno::EXIST) => return Err(Unresolved::Changed),
                Err(errno) => return Err(errno.into()),
            }
            let made = match rustix::fs::openat(parent, name.as_os_str(), DIRECTORY, Mode::empty())
            {
                Ok(made) => made,
                Err(
                    rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::NOENT,
                ) => return Err(Unresolved::Changed),
                Err(errno) => return Err(errno.into()),
            };
            current = Some(made);
        }
        let parent = current.as_ref().unwrap_or(&self.last);
        let file = match rustix::fs::openat(
            parent,
            leaf.as_os_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o666),
        ) {
            Ok(file) => file,
            Err(rustix::io::Errno::EXIST | rustix::io::Errno::LOOP) => {
                return Err(Unresolved::Changed);
            }
            Err(errno) => return Err(errno.into()),
        };
        std::fs::File::from(file)
            .write_all(content)
            .map_err(Unresolved::Io)
    }

    /// Remove the leaf from its held directory, which unlinks that name
    /// alone and never follows it, once it is still the file `read` names,
    /// the one a tool read before.
    pub(crate) fn remove(&self, read: (u64, u64)) -> Result<(), Unresolved> {
        let Some(leaf) = self.leaf_name() else {
            return Err(Unresolved::Changed);
        };
        match rustix::fs::statat(&self.last, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat)
                if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                    && identity(&stat) == read => {}
            Ok(_) | Err(rustix::io::Errno::NOENT) => return Err(Unresolved::Changed),
            Err(errno) => return Err(errno.into()),
        }
        rustix::fs::unlinkat(&self.last, leaf, AtFlags::empty()).map_err(Unresolved::from)
    }
}

/// Whether a directory in which `found` of git's repository names stand,
/// a bit each in [`REPOSITORY_NAMES`]' order, is one git takes as a
/// repository: a `HEAD`, with `objects` and `refs`, or with a `commondir`.
pub(crate) const fn holds_repository(found: u8) -> bool {
    found & 1 != 0 && ((found & 0b10 != 0 && found & 0b100 != 0) || found & 0b1000 != 0)
}

/// Whether the file `name`, in the directory `dir` whose own name is
/// `directory`, is a repository's configuration: a `config`, in any ASCII
/// case, in a `.git` or in a directory git takes as a repository, a bare
/// one or a submodule's under `.git/modules` among them. One that holds a
/// credential is a secret path, judged from what it holds.
pub(crate) fn repository_configuration(
    name: &OsStr,
    directory: Option<&OsStr>,
    dir: &OwnedFd,
) -> bool {
    name.to_str()
        .is_some_and(|name| name.eq_ignore_ascii_case("config"))
        && (directory
            .and_then(OsStr::to_str)
            .is_some_and(oath_core::workspace::is_git_name)
            || holds_repository(repository_names(dir)))
}

/// Which of git's repository names stand in `dir`, a bit each in
/// [`REPOSITORY_NAMES`]' order, each judged without following it.
pub(crate) fn repository_names(dir: &OwnedFd) -> u8 {
    let mut found = 0;
    for (index, name) in REPOSITORY_NAMES.iter().enumerate() {
        if rustix::fs::statat(dir, *name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            found |= 1 << index;
        }
    }
    found
}

/// A file's identity: its device and inode.
#[allow(clippy::useless_conversion)]
pub(crate) fn identity(stat: &rustix::fs::Stat) -> (u64, u64) {
    (u64::from(stat.st_dev), u64::from(stat.st_ino))
}

/// The content hash of `file`, read in pieces from its handle, at most
/// `size` bytes of it, its size when it was opened, so one growing while it
/// is hashed is read no further.
///
/// # Errors
///
/// Returns the I/O error that stopped the read.
pub(crate) fn hash_open(file: std::fs::File, size: u64) -> std::io::Result<ContentDigest> {
    hash_within(file, size, || true).map(|hash| hash.expect("never stopped"))
}

/// As [`hash_open`], asking `go_on` before each piece, and `None` when it
/// says to stop: a walk past its time.
pub(crate) fn hash_within(
    file: std::fs::File,
    size: u64,
    mut go_on: impl FnMut() -> bool,
) -> std::io::Result<Option<ContentDigest>> {
    let mut reader = file.take(size);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        if !go_on() {
            return Ok(None);
        }
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(Some(manifest::digest(hasher.finalize())))
}

/// Whether `error`, met walking to a path, says something on the way is not
/// a directory: a link, which `O_NOFOLLOW` refuses, or a file.
fn refused_on_the_way(error: &std::io::Error) -> bool {
    matches!(
        rustix::io::Errno::from_io_error(error),
        Some(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
    )
}

/// Hash the regular file `leaf` in `dir`, opened without following a link
/// and without blocking and judged on its handle: its hash, permission bits
/// and size, or `None` when it is not a regular file or is larger than
/// [`MAX_HASHED_BYTES`].
fn hash_leaf(dir: &OwnedFd, leaf: &OsStr) -> std::io::Result<Option<(ContentDigest, u32, u64)>> {
    let file = match rustix::fs::openat(dir, leaf, READ, Mode::empty()) {
        Ok(file) => file,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NXIO | rustix::io::Errno::NOENT) => {
            return Ok(None);
        }
        Err(errno) => return Err(errno.into()),
    };
    let stat = rustix::fs::fstat(&file)?;
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || size > MAX_HASHED_BYTES {
        return Ok(None);
    }
    let hash = hash_open(std::fs::File::from(file), size)?;
    Ok(Some((hash, stat.st_mode & 0o7777, size)))
}

/// A new temporary file in `dir`, named for this process and attempt, not
/// for the file it will become, so a long name cannot make it too long to
/// create and one a crashed host left is never in the way.
fn create_temporary(dir: &OwnedFd) -> std::io::Result<(String, OwnedFd)> {
    for _ in 0..64 {
        let attempt = TEMPORARIES.fetch_add(1, Ordering::Relaxed);
        let name = format!("{TEMPORARY_PREFIX}{}.{attempt}", std::process::id());
        match rustix::fs::openat(
            dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o666),
        ) {
            Ok(file) => return Ok((name, file)),
            Err(rustix::io::Errno::EXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free name for a publish's temporary file",
    ))
}

/// Remove the directory `leaf` in `dir` and the directories in it, never
/// through a link, refusing anything else.
fn remove_empty_dir(dir: &impl AsFd, leaf: &str) -> std::io::Result<()> {
    let inner = rustix::fs::openat(dir, leaf, DIRECTORY, Mode::empty())?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&inner)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    for name in names {
        let stat = rustix::fs::statat(&inner, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            remove_empty_dir(&inner, &name)?;
        }
    }
    rustix::fs::unlinkat(dir, leaf, AtFlags::REMOVEDIR)?;
    Ok(())
}

// ── A restore's handles ──

/// How a restore holds a directory on its way: as a directory, never
/// through a link, and whatever its mode lets its owner read, so a
/// directory a span made `0300` is still reached and written into, and a
/// held one is used as the directory every later call is relative to
/// (`Tree::parent`'s discipline).
pub(crate) const HELD: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Where a restore's walk to a directory ended.
#[derive(Debug)]
pub(crate) enum Way {
    /// Every directory on the way opened from the one before without
    /// following a link: the last, held.
    Held(OwnedFd),
    /// A directory on the way, or the one asked for, does not exist.
    Missing,
    /// A link, a file or anything else that is no directory stands on the
    /// way, or where the directory was asked for: nothing is reached through
    /// it, and what the restore meant to write there has changed.
    Blocked,
}

impl Tree {
    /// The directory `relative` names, `""` the root itself, reached from
    /// the root's handle one component at a time, each opened without
    /// following a link and held whatever its mode ([`HELD`]): a restore's
    /// way to a path, never a walk by name from the root.
    pub(crate) fn held_directory(&self, relative: &str) -> std::io::Result<Way> {
        let mut current = rustix::fs::openat(&self.root, c".", HELD, Mode::empty())?;
        for name in relative.split('/').filter(|name| !name.is_empty()) {
            current = match rustix::fs::openat(&current, name, HELD, Mode::empty()) {
                Ok(next) => next,
                Err(rustix::io::Errno::NOENT) => return Ok(Way::Missing),
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    return Ok(Way::Blocked);
                }
                Err(errno) => return Err(errno.into()),
            };
        }
        Ok(Way::Held(current))
    }

    /// The directory holding `relative`, held as [`Self::held_directory`]
    /// holds one, and the path's last name.
    pub(crate) fn held_way<'p>(&self, relative: &'p str) -> std::io::Result<(Way, &'p str)> {
        let (dirs, leaf) = relative.rsplit_once('/').unwrap_or(("", relative));
        Ok((self.held_directory(dirs)?, leaf))
    }
}

/// Rename `from` in `from_dir` to `to` in `to_dir` with `RENAME_NOREPLACE`,
/// the one flag a restore renames with, so nothing ever lands on a name that
/// holds something: one that does is refused `EEXIST`. No fallback: a
/// filesystem that refuses the flag refuses the restore, found by its probe
/// before anything is written (step 4).
pub(crate) fn rename_noreplace(
    from_dir: &OwnedFd,
    from: &str,
    to_dir: &OwnedFd,
    to: &str,
) -> rustix::io::Result<()> {
    rustix::fs::renameat_with(
        from_dir,
        from,
        to_dir,
        to,
        rustix::fs::RenameFlags::NOREPLACE,
    )
}

/// Make the link `name` in `dir`, its target's text `target`, never
/// following anything: refused `EEXIST` where something stands there.
pub(crate) fn make_link(dir: &OwnedFd, name: &str, target: &str) -> rustix::io::Result<()> {
    rustix::fs::symlinkat(target, dir, name)
}

/// Remove the directory `name` in `dir` in place, never moving it: refused
/// `ENOTEMPTY` where it holds anything, `ENOTDIR` where it is no directory,
/// a link among them, which is never followed.
pub(crate) fn remove_directory(dir: &OwnedFd, name: &str) -> rustix::io::Result<()> {
    rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)
}

/// Make the directory `name` in `dir` at `mode`, refused `EEXIST` where
/// something stands there.
pub(crate) fn make_directory(dir: &OwnedFd, name: &str, mode: u32) -> rustix::io::Result<()> {
    rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(mode))
}

/// Open the directory `held` holds to read and sync it: through `.` from
/// its own handle, so the directory opened is the one held, never one a
/// name now leads to. A held handle cannot be synced itself.
pub(crate) fn readable(held: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(held, c".", DIRECTORY, Mode::empty())
}

/// Sync the directory `held` holds (as [`Tree::write_replacing`] syncs its
/// directory).
pub(crate) fn sync_held(held: &OwnedFd) -> std::io::Result<()> {
    rustix::fs::fsync(readable(held)?)?;
    Ok(())
}

/// An error that a change was found changed when it was looked at again.
pub(crate) fn changed(relative: &str) -> std::io::Error {
    std::io::Error::other(format!(
        "{relative} changed during the publish, after it was judged"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test's function, run as a resolution is about to open a directory
    /// it judged, or to step back through `..`: the moment a swap would be
    /// made between the two.
    type Step = Box<dyn FnMut(&OsStr)>;

    thread_local! {
        static BEFORE_STEP: std::cell::RefCell<Option<Step>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Run the function armed for this thread, if any.
    pub(super) fn before_step(name: &OsStr) {
        BEFORE_STEP.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(name);
            }
        });
    }

    /// Arm `hook` for this thread.
    fn arm(hook: impl FnMut(&OsStr) + 'static) {
        BEFORE_STEP.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    }

    // An instruction file is read through no-follow handles, never through a
    // link at the path or on the way, and never past its bound.
    #[test]
    fn a_bounded_read_follows_no_link_and_reads_nothing_past_its_bound() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("AGENTS.md"), b"elsewhere").unwrap();
        std::fs::write(root.path().join("AGENTS.md"), b"rules").unwrap();
        std::fs::create_dir(root.path().join("docs")).unwrap();
        std::fs::write(root.path().join("docs/AGENTS.md"), vec![b'x'; 100]).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("linked")).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("AGENTS.md"),
            root.path().join("docs/CLAUDE.md"),
        )
        .unwrap();
        std::fs::write(root.path().join("file"), b"f").unwrap();
        let tree = Tree::open(root.path()).unwrap();
        assert_eq!(
            tree.read_bounded("AGENTS.md", 10).unwrap(),
            Bounded::File {
                size: 5,
                content: Some(b"rules".to_vec())
            }
        );
        assert_eq!(
            tree.read_bounded("docs/AGENTS.md", 10).unwrap(),
            Bounded::File {
                size: 100,
                content: None
            }
        );
        assert_eq!(
            tree.read_bounded("linked/AGENTS.md", 100).unwrap(),
            Bounded::Absent,
            "a link on the way reaches nothing"
        );
        assert_eq!(
            tree.read_bounded("docs/CLAUDE.md", 100).unwrap(),
            Bounded::Other,
            "a link at the path is never read"
        );
        assert_eq!(
            tree.read_bounded("file/AGENTS.md", 100).unwrap(),
            Bounded::Absent
        );
        assert_eq!(
            tree.read_bounded("missing/AGENTS.md", 100).unwrap(),
            Bounded::Absent
        );
        assert_eq!(tree.read_bounded("docs", 100).unwrap(), Bounded::Other);
    }

    // A link swapped in for a directory on the way is refused, never followed:
    // nothing is written where it points.
    #[test]
    fn a_link_on_the_way_is_never_followed() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("src")).unwrap();
        let tree = Tree::open(root.path()).unwrap();
        assert_eq!(tree.find("src/lib.rs").unwrap(), Found::Other);
        assert!(
            tree.write_replacing("src/lib.rs", b"x", |m| m, |_| Ok(()))
                .is_err()
        );
        assert!(tree.read("src/lib.rs", 1024).is_err());
        assert!(!elsewhere.path().join("lib.rs").exists());
    }

    // A link at the path itself is replaced by the rename, never written
    // through; read, it is refused.
    #[test]
    fn a_link_at_the_path_is_replaced_never_written_through() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("target"), "theirs").unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("target"),
            root.path().join("notes.txt"),
        )
        .unwrap();
        let tree = Tree::open(root.path()).unwrap();
        assert_eq!(tree.find("notes.txt").unwrap(), Found::Other);
        assert!(tree.read("notes.txt", 1024).is_err());
        tree.write_replacing("notes.txt", b"ours", |m| m, |_| Ok(()))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(elsewhere.path().join("target")).unwrap(),
            "theirs"
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("notes.txt")).unwrap(),
            "ours"
        );
    }

    // A write looks again before its rename and stops if `ready` refuses,
    // leaving the file as it was and no temporary file behind.
    #[test]
    fn a_write_that_is_not_ready_leaves_the_file_as_it_was() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a.txt"), "before").unwrap();
        let tree = Tree::open(root.path()).unwrap();
        let refused = tree.write_replacing("a.txt", b"after", |m| m, |_| Err(changed("a.txt")));
        assert!(refused.is_err());
        assert_eq!(
            std::fs::read_to_string(root.path().join("a.txt")).unwrap(),
            "before"
        );
        let left: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
    }

    /// A folder, canonical, and a directory beside it, outside it.
    fn folder() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(root.join("src/deep")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("src/lib.rs"), "lib").unwrap();
        std::fs::write(root.join("AGENTS.md"), "rules").unwrap();
        std::fs::write(outside.join("secret"), "secret").unwrap();
        let root = root.canonicalize().unwrap();
        let outside = outside.canonicalize().unwrap();
        (dir, root, outside)
    }

    fn resolved(tree: &Tree, path: &str) -> Result<String, String> {
        tree.resolve(path)
            .map(|resolved| resolved.relative())
            .map_err(|error| format!("{error:?}"))
    }

    // The resolver keeps today's meaning exactly: a link inside the folder is
    // followed, relative, absolute or through `..` within it, the leaf
    // included, as `CLAUDE.md -> AGENTS.md` must be; a path that does not exist
    // yet resolves as named.
    #[test]
    fn a_link_inside_the_folder_is_followed_through_handles() {
        let (_dir, root, _outside) = folder();
        std::os::unix::fs::symlink("AGENTS.md", root.join("CLAUDE.md")).unwrap();
        std::os::unix::fs::symlink("src", root.join("alias")).unwrap();
        std::os::unix::fs::symlink(root.join("src"), root.join("absolute")).unwrap();
        std::os::unix::fs::symlink("../lib.rs", root.join("src/deep/up")).unwrap();
        std::os::unix::fs::symlink(".", root.join("here")).unwrap();
        let tree = Tree::open(&root).unwrap();
        for (path, expected) in [
            ("CLAUDE.md", "AGENTS.md"),
            ("alias/lib.rs", "src/lib.rs"),
            ("absolute/lib.rs", "src/lib.rs"),
            ("src/deep/up", "src/lib.rs"),
            ("here/here/src", "src"),
            ("./src//lib.rs", "src/lib.rs"),
            ("alias/new/file.rs", "src/new/file.rs"),
            ("here", ""),
        ] {
            assert_eq!(resolved(&tree, path).as_deref(), Ok(expected), "{path}");
        }
        let claude = tree.resolve("CLAUDE.md").unwrap();
        assert_eq!(claude.leaf_type(), Some(FileType::RegularFile));
        assert!(tree.resolve("src").unwrap().is_directory());
        assert!(!tree.resolve("src/missing.rs").unwrap().exists());
    }

    // A path leaving the folder, by the caller's `..` or root, by a link out of
    // it, by a link's `..` past the root, by a link whose target does not
    // exist, or by more than 40 links, is refused as outside; an empty path
    // names nothing.
    #[test]
    fn a_path_leaving_the_folder_by_any_route_is_refused() {
        let (_dir, root, outside) = folder();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("leaf")).unwrap();
        std::os::unix::fs::symlink("..", root.join("up")).unwrap();
        std::os::unix::fs::symlink("missing", root.join("dangling")).unwrap();
        std::os::unix::fs::symlink("src/lib.rs/x", root.join("through")).unwrap();
        // A chain of 41 links, each to the next, ending at a file.
        for i in 0..41 {
            std::os::unix::fs::symlink(format!("chain{}", i + 1), root.join(format!("chain{i}")))
                .unwrap();
        }
        std::fs::write(root.join("chain41"), "end").unwrap();
        let tree = Tree::open(&root).unwrap();
        for path in [
            "../outside/secret",
            "/etc/passwd",
            "out/secret",
            "out",
            "leaf",
            "up/outside/secret",
            "dangling",
            "dangling/new",
            "through",
            "chain0",
        ] {
            assert_eq!(
                resolved(&tree, path),
                Err("Outside".to_owned()),
                "{path} must not resolve"
            );
        }
        assert_eq!(resolved(&tree, "chain1").as_deref(), Ok("chain41"));
        assert_eq!(resolved(&tree, ""), Err("Empty".to_owned()));
    }

    // A path through a file resolves as named, nothing past the file reachable;
    // a path that resolved and then changed is refused by its verification, and
    // one that did not passes it.
    #[test]
    fn a_resolution_verified_after_a_swap_is_refused_as_changed() {
        let (_dir, root, outside) = folder();
        let tree = Tree::open(&root).unwrap();
        let blocked = tree.resolve("src/lib.rs/x").unwrap();
        assert!(blocked.blocked() && !blocked.exists());
        assert!(matches!(blocked.verify(), Err(Unresolved::Changed)));
        let resolved = tree.resolve("src/deep/x.rs").unwrap();
        assert!(resolved.verify().is_ok());
        // Another real directory put at a name on the way.
        std::fs::rename(root.join("src/deep"), root.join("src/deep.aside")).unwrap();
        std::fs::create_dir(root.join("src/deep")).unwrap();
        assert!(matches!(resolved.verify(), Err(Unresolved::Changed)));
        std::fs::remove_dir(root.join("src/deep")).unwrap();
        std::fs::rename(root.join("src/deep.aside"), root.join("src/deep")).unwrap();
        assert!(resolved.verify().is_ok());
        std::fs::rename(root.join("src"), root.join("src.aside")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("src")).unwrap();
        assert!(matches!(resolved.verify(), Err(Unresolved::Changed)));
        let leaf = tree.resolve("AGENTS.md").unwrap();
        std::fs::rename(root.join("AGENTS.md"), root.join("AGENTS.aside")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("AGENTS.md")).unwrap();
        assert!(matches!(leaf.verify(), Err(Unresolved::Changed)));
        assert!(matches!(leaf.open_read(), Err(Unresolved::Changed)));
        let absent = tree.resolve("new.rs").unwrap();
        std::fs::write(root.join("new.rs"), "appeared").unwrap();
        assert!(matches!(absent.verify(), Err(Unresolved::Changed)));
        assert!(matches!(absent.create(b"x"), Err(Unresolved::Changed)));
        assert_eq!(
            std::fs::read_to_string(root.join("new.rs")).unwrap(),
            "appeared"
        );
    }

    // Whether a write makes or changes a directory git takes as a repository is
    // judged from what the one walk found in each directory it reached, and
    // from the path written.
    #[test]
    fn a_write_completing_or_changing_a_repository_is_found_from_the_walk() {
        let (_dir, root, _outside) = folder();
        std::fs::create_dir_all(root.join("bare/objects")).unwrap();
        std::fs::create_dir_all(root.join("bare/refs")).unwrap();
        std::fs::create_dir_all(root.join("half/objects")).unwrap();
        std::fs::write(root.join("half/HEAD"), "ref").unwrap();
        std::os::unix::fs::symlink("bare", root.join("linked")).unwrap();
        let tree = Tree::open(&root).unwrap();
        let judged = |path: &str| tree.resolve(path).unwrap().repository_written();
        assert_eq!(judged("bare/HEAD").as_deref(), Some("bare"));
        assert_eq!(judged("linked/HEAD").as_deref(), Some("bare"));
        assert_eq!(judged("half/refs").as_deref(), Some("half"));
        assert_eq!(judged("half/config").as_deref(), None);
        assert_eq!(judged("half/objects/x").as_deref(), None);
        std::fs::create_dir_all(root.join("half/refs")).unwrap();
        assert_eq!(judged("half/config").as_deref(), Some("half"));
        assert_eq!(judged("src/lib.rs").as_deref(), None);
        assert_eq!(judged("new/commondir").as_deref(), None);
    }

    // A check on what stands at a path, and a read of it, open without
    // blocking: a FIFO is found as something else and refused, never waited on,
    // and a read past its bound is refused.
    #[test]
    fn a_fifo_is_neither_hashed_nor_read_and_a_read_is_bounded() {
        let (_dir, root, _outside) = folder();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root.join("fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        // Each looked at from a thread of its own, so one that waited on the
        // FIFO would fail the test rather than hang it.
        let at = root.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let tree = Tree::open(&at).unwrap();
            let _ = tx.send((
                tree.find("fifo").unwrap(),
                tree.reach("fifo").unwrap(),
                tree.read("fifo", 1024).is_err(),
            ));
        });
        let (found, reached, refused) = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the host never waits on a FIFO");
        assert_eq!(found, Found::Other);
        assert_eq!(reached, Reached::Real(FileState::Other));
        assert!(refused);
        let tree = Tree::open(&root).unwrap();
        assert!(tree.read("src/lib.rs", 2).is_err(), "past its bound");
        assert_eq!(tree.read("src/lib.rs", 3).unwrap().unwrap().0, b"lib");
        std::os::unix::fs::symlink("src", root.join("alias")).unwrap();
        assert_eq!(tree.reach("alias/lib.rs").unwrap(), Reached::ThroughOther);
        assert_eq!(
            tree.reach("src/lib.rs/x").unwrap(),
            Reached::ThroughFile("src/lib.rs".to_owned())
        );
    }

    // A file is hashed at most to its size when it was opened, so one growing
    // while it is hashed is read no further.
    #[test]
    fn a_file_growing_while_it_is_hashed_is_hashed_to_its_size_when_opened() {
        let (_dir, root, _outside) = folder();
        let path = root.join("growing");
        std::fs::write(&path, "first").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b" and more")
            .unwrap();
        assert_eq!(
            hash_open(file, size).unwrap(),
            manifest::hash_bytes(b"first")
        );
    }

    // A directory replaced between the walk's judgement of it and its opening,
    // or one stepped back to through `..` that is no longer the one the walk
    // came through, is a change, never walked on.
    #[test]
    fn a_directory_changed_while_it_is_resolved_is_refused_as_changed() {
        let (_dir, root, _outside) = folder();
        let tree = Tree::open(&root).unwrap();
        let at = root.clone();
        arm(move |name| {
            if name == "src" {
                std::fs::rename(at.join("src"), at.join("src.aside")).unwrap();
                std::fs::create_dir_all(at.join("src")).unwrap();
                std::fs::write(at.join("src/lib.rs"), "another").unwrap();
            }
        });
        assert!(matches!(
            tree.resolve("src/lib.rs"),
            Err(Unresolved::Changed)
        ));

        let (_dir, root, _outside) = folder();
        std::os::unix::fs::symlink("../lib.rs", root.join("src/deep/up")).unwrap();
        let tree = Tree::open(&root).unwrap();
        let at = root.clone();
        arm(move |name| {
            if name == ".." {
                std::fs::rename(at.join("src/deep"), at.join("deep")).unwrap();
            }
        });
        assert!(matches!(
            tree.resolve("src/deep/up"),
            Err(Unresolved::Changed)
        ));
        arm(|_| {});
    }

    // A read, a write in place and a removal act only on the file the
    // resolution found and the tool read: another file put at its name since, a
    // link above all, is a change, and nothing outside is touched.
    #[test]
    fn a_leaf_changed_since_it_was_read_is_neither_read_written_nor_removed() {
        let (_dir, root, outside) = folder();
        let tree = Tree::open(&root).unwrap();
        let resolved = tree.resolve("src/lib.rs").unwrap();
        let (_, stat) = resolved.open_read().unwrap().unwrap();
        let read = identity(&stat);
        // Another regular file in its place, inside the folder.
        std::fs::rename(root.join("src/lib.rs"), root.join("src/lib.aside")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "another").unwrap();
        assert!(matches!(resolved.open_read(), Err(Unresolved::Changed)));
        assert!(matches!(
            resolved.write_in_place(read, b"written"),
            Err(Unresolved::Changed)
        ));
        assert!(matches!(resolved.remove(read), Err(Unresolved::Changed)));
        assert_eq!(
            std::fs::read_to_string(root.join("src/lib.rs")).unwrap(),
            "another"
        );
        // A link out of the folder in its place.
        std::fs::remove_file(root.join("src/lib.rs")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("src/lib.rs")).unwrap();
        assert!(matches!(resolved.open_read(), Err(Unresolved::Changed)));
        assert!(matches!(
            resolved.write_in_place(read, b"written"),
            Err(Unresolved::Changed)
        ));
        assert!(matches!(resolved.remove(read), Err(Unresolved::Changed)));
        assert_eq!(
            std::fs::read_to_string(outside.join("secret")).unwrap(),
            "secret"
        );
        assert!(
            std::fs::symlink_metadata(root.join("src/lib.rs"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    // A creation makes each missing directory itself and the file exclusively:
    // a directory or a file that appeared at its name since the resolution is a
    // change, never written into or over.
    #[test]
    fn a_creation_finding_its_name_taken_since_it_was_resolved_is_refused() {
        let (_dir, root, _outside) = folder();
        let tree = Tree::open(&root).unwrap();
        let resolved = tree.resolve("made/new.rs").unwrap();
        std::fs::create_dir(root.join("made")).unwrap();
        assert!(matches!(resolved.create(b"x"), Err(Unresolved::Changed)));
        assert!(!root.join("made/new.rs").exists());
        let resolved = tree.resolve("src/new.rs").unwrap();
        std::fs::write(root.join("src/new.rs"), "appeared").unwrap();
        assert!(matches!(resolved.create(b"x"), Err(Unresolved::Changed)));
        assert_eq!(
            std::fs::read_to_string(root.join("src/new.rs")).unwrap(),
            "appeared"
        );
        let resolved = tree.resolve("made/deeper/new.rs").unwrap();
        resolved.create(b"made").unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("made/deeper/new.rs")).unwrap(),
            "made"
        );
    }

    // A file larger than any change set can carry is found as something other
    // than a file, never hashed to its end.
    #[test]
    fn a_file_larger_than_a_change_set_is_found_as_other_and_never_hashed() {
        let (_dir, root, _outside) = folder();
        let file = std::fs::File::create(root.join("huge")).unwrap();
        file.set_len(MAX_HASHED_BYTES + 1).unwrap();
        let tree = Tree::open(&root).unwrap();
        assert_eq!(tree.find("huge").unwrap(), Found::Other);
        assert_eq!(tree.reach("huge").unwrap(), Reached::Real(FileState::Other));
        file.set_len(MAX_HASHED_BYTES).unwrap();
        assert!(matches!(tree.find("huge").unwrap(), Found::File { .. }));
    }
}
