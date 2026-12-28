//! The `COPY` backend: a view as a copy of its parent.
//!
//! Files are copied with [`std::io::copy`], which between two files on Linux
//! uses `copy_file_range` and lets a filesystem that can share extents, such
//! as Btrfs or XFS, share them instead of duplicating the bytes. That is the
//! "reflinked where the filesystem allows", without a second code path for it.
//!
//! A link is copied as a link to the same target, never followed. Anything
//! named `.git` or `.oath`, in any case and at any depth, is not copied: a view
//! has no Git metadata of its own, and does not carry a root's policy files. A
//! socket or a device is not copied either, because there is nothing a view
//! could do with one. A publish never touches what a view did not receive, so
//! the parent's socket stays where it is. A secret path is carried as an empty
//! file, and another name of a secret file is emptied too, so a child's view
//! holds the path without what it held.
//!
//! The parent is walked as the host walks any tree a process can write
//! ([`super::walk`]): through handles, each entry judged on its directory's
//! handle, each file opened from that handle without following a link and
//! without blocking, judged a regular file on its own handle and copied at most
//! to its size when it was opened, and a link read from its directory's handle.
//! A directory swapped for a link while the copy runs is not entered, and a
//! file swapped for a FIFO, a socket or a link is not copied, so a child's view
//! is never filled from outside the folder. A copy past its bounds is refused
//! ([`TooLarge`]) rather than given as a whole copy it is not.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::handles::{DIRECTORY, Tree};
use super::manifest::{skipped, written};
use super::walk::{self, Admit, Bounds, Budget, TooLarge, Visitor};

/// What a copy leaves out of what it copies.
#[derive(Debug)]
pub(super) enum Leaving<'a> {
    /// Nothing but what no copy carries.
    Nothing,
    /// These workspace-relative paths, each with all below it.
    These(&'a BTreeSet<String>),
    /// What Git ignores and does not track, asked as it copies.
    Ignored(&'a mut super::git::LeftOut),
}

/// Copy the tree at `from` into the directory `to`, which must exist and hold
/// nothing the tree does, within `bounds`, without what `leaving` says. A
/// directory left with nothing in it is made all the same.
///
/// # Errors
///
/// Returns the I/O error that stopped the copy, and [`TooLarge`] as an I/O
/// error ([`TooLarge::of`]) past `bounds`. A partial copy is left for the
/// caller to remove: it is always made in a staging directory.
pub(super) fn copy_within(
    from: &Path,
    to: &Path,
    leaving: Leaving<'_>,
    bounds: Bounds,
    secrets: &std::sync::Arc<crate::secret_paths::SecretRules>,
) -> std::io::Result<()> {
    let tree = Tree::open(from)?;
    let start = rustix::fs::openat(tree.root(), c".", DIRECTORY, rustix::fs::Mode::empty())?;
    let mut copying = Copying {
        to,
        leaving,
        secrets: crate::secret_paths::SecretJudge::new(std::sync::Arc::clone(secrets)),
        linked: Vec::new(),
        secret_files: std::collections::HashSet::new(),
    };
    let mut budget = Budget::new(bounds);
    walk::walk(
        "copy",
        &tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        &mut copying,
    )?;
    if let Some(partial) = budget.stopped() {
        return Err(TooLarge(partial).into_io());
    }
    // Another name of a secret file, copied before it was known to be one,
    // is emptied.
    for (copied, identity) in &copying.linked {
        if copying.secret_files.contains(identity) {
            empty_copy(&to.join(copied))?;
        }
    }
    Ok(())
}

/// Empty the copy at `path`, in the host's staging directory, keeping its
/// mode: its owner's write given for the moment where the copy has none.
fn empty_copy(path: &Path) -> std::io::Result<()> {
    let mode = std::fs::symlink_metadata(path)?.permissions().mode() & 0o7777;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o200))?;
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// A copy being made by a walk. The destination is a staging directory in
/// the host's own state, which no process reaches, so it is written by
/// name.
struct Copying<'a> {
    to: &'a Path,
    leaving: Leaving<'a>,
    /// What is a secret path, carried as an empty file.
    secrets: crate::secret_paths::SecretJudge,
    /// Each file copied that has more than one name, by its path and
    /// identity.
    linked: Vec<(PathBuf, (u64, u64))>,
    /// Each secret file with more than one name, by identity.
    secret_files: std::collections::HashSet<(u64, u64)>,
}

impl Visitor for Copying<'_> {
    fn admit(&mut self, name: &OsStr, shown: &Path) -> Admit {
        let left_out = || match &self.leaving {
            Leaving::Nothing => false,
            Leaving::These(paths) => paths.contains(&written(shown)),
            Leaving::Ignored(asked) => asked.holds(&written(shown)),
        };
        if skipped(name) || left_out() {
            Admit::Skip
        } else {
            Admit::Judge
        }
    }

    fn listed(
        &mut self,
        shown: &Path,
        _dir: &OwnedFd,
        names: &[std::ffi::OsString],
    ) -> std::io::Result<()> {
        match &mut self.leaving {
            Leaving::Ignored(asked) => asked.listed(shown, names),
            _ => Ok(()),
        }
    }

    fn entered(&mut self, shown: &Path, _dir: &OwnedFd) -> std::io::Result<()> {
        if shown.as_os_str().is_empty() {
            return Ok(());
        }
        std::fs::create_dir(self.to.join(shown))
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        let Some((file, stat)) = walk::open_regular(dir, name).map_err(|e| walk::at(shown, e))?
        else {
            return Ok(());
        };
        let identity = super::handles::identity(&stat);
        let secret = self.secrets.is_secret(&written(shown));
        if stat.st_nlink > 1 {
            if secret {
                self.secret_files.insert(identity);
            } else {
                self.linked.push((shown.to_path_buf(), identity));
            }
        }
        // Carried as an empty file, none of it read.
        let size = if secret {
            0
        } else {
            u64::try_from(stat.st_size).unwrap_or(u64::MAX)
        };
        if !budget.bytes(size) {
            return Ok(());
        }
        let mode = stat.st_mode & 0o7777;
        let mut target = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.to.join(shown))?;
        std::io::copy(&mut file.take(size), &mut target).map_err(|e| walk::at(shown, e))?;
        // Copies the permission bits too, so an executable stays one.
        target.set_permissions(std::fs::Permissions::from_mode(mode))
    }

    fn link(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        _real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<Option<PathBuf>> {
        match rustix::fs::readlinkat(dir, name, Vec::new()) {
            Ok(target) => {
                use std::os::unix::ffi::OsStringExt as _;
                let target = std::ffi::OsString::from_vec(target.into_bytes());
                std::os::unix::fs::symlink(target, self.to.join(shown))?;
            }
            // No longer a link: swapped since it was judged, and not copied.
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => {}
            Err(errno) => return Err(walk::at(shown, errno.into())),
        }
        Ok(None)
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_keeps_content_modes_and_links_and_leaves_git_and_policy_behind() {
        let from = tempfile::tempdir().unwrap();
        let to = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(from.path().join(".git/hooks")).unwrap();
        std::fs::write(from.path().join(".git/hooks/pre-commit"), "evil").unwrap();
        std::fs::create_dir_all(from.path().join("src/nested/.git")).unwrap();
        std::fs::create_dir_all(from.path().join("src/.Git")).unwrap();
        std::fs::create_dir_all(from.path().join(".oath/policies")).unwrap();
        std::fs::write(from.path().join(".oath/policies/allow.toml"), "x").unwrap();
        std::fs::write(from.path().join("src/lib.rs"), "fn main() {}").unwrap();
        std::fs::write(from.path().join("run"), "#!/bin/sh").unwrap();
        std::fs::set_permissions(
            from.path().join("run"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("src/lib.rs", from.path().join("link")).unwrap();

        copy_within(
            from.path(),
            to.path(),
            Leaving::Nothing,
            Bounds::HOST,
            &std::sync::Arc::default(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(to.path().join("src/lib.rs")).unwrap(),
            "fn main() {}"
        );
        let mode = std::fs::metadata(to.path().join("run"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0);
        assert_eq!(
            std::fs::read_link(to.path().join("link")).unwrap(),
            Path::new("src/lib.rs")
        );
        assert!(!to.path().join(".git").exists());
        assert!(!to.path().join("src/nested/.git").exists());
        assert!(!to.path().join("src/.Git").exists());
        assert!(!to.path().join(".oath").exists());
    }
}
