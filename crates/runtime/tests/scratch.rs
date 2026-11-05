//! What a test leaves behind: nothing.
//!
//! A test's temporary directory can come to hold a tree the host made
//! read-only, an explorer's `SNAPSHOT_RO` view among them, or a directory a
//! sandboxed process made unreadable; removing the directory cannot enter
//! either, and `tempfile` says nothing when its removal fails, so the tree
//! outlives the test. [`Scratch`] makes every directory under it writable
//! again before it is removed, through the host's own handle walk
//! (`oath_execution::isolation::make_removable`), which follows no link out
//! of it, and says on standard error what it could not remove.

// Shared by test binaries that each use part of it.
#![allow(
    dead_code,
    reason = "each test binary uses a different part of this module"
)]

use std::path::Path;

/// A temporary directory, removed whole when dropped, read-only trees
/// under it included.
#[derive(Debug)]
pub(crate) struct Scratch(Option<tempfile::TempDir>);

impl Scratch {
    pub(crate) fn new() -> Self {
        Self(Some(tempfile::tempdir().expect("a temporary directory")))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_ref().expect("held until dropped").path()
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

/// A [`Scratch`] in the system's temporary directory, as
/// `tempfile::tempdir` makes one: what every fixture of this binary makes
/// its directory with.
///
/// # Errors
///
/// When the directory cannot be made.
pub(crate) fn tempdir() -> std::io::Result<Scratch> {
    tempfile::tempdir().map(|dir| Scratch(Some(dir)))
}

/// A [`Scratch`] in `dir`, as `tempfile::tempdir_in` makes one.
///
/// # Errors
///
/// When the directory cannot be made.
pub(crate) fn tempdir_in(dir: impl AsRef<Path>) -> std::io::Result<Scratch> {
    tempfile::tempdir_in(dir).map(|made| Scratch(Some(made)))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        use std::io::Write as _;
        let Some(dir) = self.0.take() else { return };
        let path = dir.path().to_owned();
        if let Err(error) = oath_execution::isolation::make_removable(&path) {
            let _ = writeln!(
                std::io::stderr(),
                "{} could not be made writable to remove: {error}",
                path.display()
            );
        }
        if let Err(error) = dir.close() {
            let _ = writeln!(
                std::io::stderr(),
                "{} was not removed whole: {error}",
                path.display()
            );
        }
    }
}
