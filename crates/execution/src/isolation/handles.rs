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

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use oath_core::artifact::ContentDigest;

use super::manifest;

/// How a directory on the way is opened: as a directory, never through a
/// link.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The prefix of a write's temporary files, which recovery removes.
pub(crate) const TEMPORARY_PREFIX: &str = ".oath-publish.";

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

/// A workspace's directory, opened once.
#[derive(Debug)]
pub(crate) struct Tree {
    root: OwnedFd,
}

impl Tree {
    /// Open the workspace at `dir`.
    pub(crate) fn open(dir: &Path) -> std::io::Result<Self> {
        let root = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { root })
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

    /// What stands at `relative`, a link anywhere on the way counted as
    /// [`Found::Other`].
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
            FileType::RegularFile => {
                let bytes = read_leaf(&dir, leaf)?;
                Ok(Found::File {
                    hash: manifest::hash_bytes(&bytes),
                    mode: stat.st_mode & 0o7777,
                })
            }
            _ => Ok(Found::Other),
        }
    }

    /// The content of the regular file at `relative` and its permission
    /// bits, read from one handle, or `None` when nothing is there. A link
    /// at the path or on the way is an error, never followed.
    pub(crate) fn read(&self, relative: &str) -> std::io::Result<Option<(Vec<u8>, u32)>> {
        let Some((dir, leaf)) = self.parent(relative, false)? else {
            return Ok(None);
        };
        let file = match rustix::fs::openat(
            &dir,
            leaf,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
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
        let mut bytes = Vec::new();
        std::fs::File::from(file).read_to_end(&mut bytes)?;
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

/// Whether `error`, met walking to a path, says something on the way is not
/// a directory: a link, which `O_NOFOLLOW` refuses, or a file.
fn refused_on_the_way(error: &std::io::Error) -> bool {
    matches!(
        rustix::io::Errno::from_io_error(error),
        Some(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
    )
}

/// Read the regular file `leaf` in `dir`, never through a link.
fn read_leaf(dir: &OwnedFd, leaf: &str) -> std::io::Result<Vec<u8>> {
    let file = rustix::fs::openat(
        dir,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut bytes = Vec::new();
    std::fs::File::from(file).read_to_end(&mut bytes)?;
    Ok(bytes)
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

/// An error that a change was found changed when it was looked at again.
pub(crate) fn changed(relative: &str) -> std::io::Error {
    std::io::Error::other(format!(
        "{relative} changed during the publish, after it was judged"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(tree.read("src/lib.rs").is_err());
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
        assert!(tree.read("notes.txt").is_err());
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
}
