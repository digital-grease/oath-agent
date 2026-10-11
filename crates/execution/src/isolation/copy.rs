//! The `COPY` backend: a view as a copy of its parent.
//!
//! Files are copied with [`std::fs::copy`], which on Linux uses
//! `copy_file_range` and lets a filesystem that can share extents, such as
//! Btrfs or XFS, share them instead of duplicating the bytes. That is the
//! "reflinked where the filesystem allows", without a second code path for it.
//!
//! A link is copied as a link to the same target, never followed. Anything
//! named `.git` or `.oath`, in any case and at any depth, is not copied: a view
//! has no Git metadata of its own, and does not carry a root's policy files. A
//! socket or a device is not copied either, because there is nothing a view
//! could do with one. A publish never touches what a view did not receive, so
//! the parent's socket stays where it is.

use std::path::Path;

use super::manifest::skipped;

/// Copy the tree at `from` into the directory `to`, which must exist and be
/// empty.
///
/// # Errors
///
/// Returns the I/O error that stopped the copy. A partial copy is left for
/// the caller to remove: it is always made in a staging directory.
pub(super) fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if skipped(&entry.file_name()) {
            continue;
        }
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            std::fs::create_dir(&target)?;
            copy_tree(&source, &target)?;
        } else if kind.is_file() {
            // Copies the permission bits too, so an executable stays one.
            std::fs::copy(&source, &target)?;
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&source)?, &target)?;
        }
    }
    Ok(())
}

/// Copy the tree at `from` into the directory `to`, as [`copy_tree`] does,
/// leaving out the workspace-relative paths in `left_out`: what Git ignores
/// and does not track, for a verifier's copy of a root. A directory left with
/// nothing in it is made all the same.
///
/// # Errors
///
/// As [`copy_tree`].
pub(super) fn copy_tree_except(
    from: &Path,
    to: &Path,
    left_out: &std::collections::BTreeSet<String>,
) -> std::io::Result<()> {
    copy_except(from, to, "", left_out)
}

fn copy_except(
    from: &Path,
    to: &Path,
    prefix: &str,
    left_out: &std::collections::BTreeSet<String>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if skipped(&entry.file_name()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if left_out.contains(&path) {
            continue;
        }
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            std::fs::create_dir(&target)?;
            copy_except(&source, &target, &path, left_out)?;
        } else if kind.is_file() {
            std::fs::copy(&source, &target)?;
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&source)?, &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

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

        copy_tree(from.path(), to.path()).unwrap();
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
