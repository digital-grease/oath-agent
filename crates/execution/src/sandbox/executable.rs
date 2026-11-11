//! The host's own executable, as a sandbox binds it
//! (item 1).
//!
//! Two of a sandbox's mounts are the host's own build: the Landlock step
//! ([`super::landlock::TARGET`]) and the egress forwarder
//! ([`crate::egress::FORWARDER_TARGET`]), each the installed binary's
//! hidden subcommand. A host that bound them by the path it started from
//! would bind whatever is at that path at each launch: a binary replaced by
//! rename while the host serves would run in its sandboxes, a forwarder of
//! another build talking to this host's gateway, and one removed would fail
//! with bubblewrap's generic error.
//!
//! So a host opens its own executable once, at its start, from
//! `/proc/self/exe`, which names the file the process runs whatever its
//! path names now ([`HostExecutable::own`]), keeps the descriptor, and every
//! launch binds the executable read-only from a copy of it (bubblewrap's
//! `--ro-bind-fd`), never by its path. bubblewrap then checks that what it
//! mounted is the descriptor's file, by device and inode, and refuses the
//! sandbox otherwise.
//!
//! # Where bubblewrap cannot
//!
//! bubblewrap resolves a descriptor through its `/proc/self/fd` link, the
//! name the file was opened by, before it mounts it, so it binds a file
//! from a descriptor only while that name is on disk: a file moved or
//! renamed is bound, its link following it, but one whose name was removed,
//! or replaced by a rename over it as an install does, is not, though the
//! file lives on under another name or none (bubblewrap 0.13.1, tested by
//! this unit). A launch that needs such an executable is refused with the
//! reason, before bubblewrap runs, said of a replaced executable before the
//! descriptor: the host never binds another build in its place, and the person
//! is told to restart it ([`HostExecutable::bindable`]).
//!
//! A library's tests have no installed binary of their own, and name an
//! executable by its path ([`HostExecutable::at`]), bound by that path as
//! before.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// An executable a sandbox binds: the host's own, from the descriptor it
/// opened at its start, or one named by its path.
#[derive(Debug, Clone)]
pub struct HostExecutable {
    path: PathBuf,
    descriptor: Option<Arc<std::fs::File>>,
}

impl PartialEq for HostExecutable {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && match (&self.descriptor, &other.descriptor) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for HostExecutable {}

impl HostExecutable {
    /// This process's own executable, opened from `/proc/self/exe`, its
    /// path the link's: what a host binds into its sandboxes for its life.
    ///
    /// # Errors
    ///
    /// When `/proc/self/exe` cannot be read or opened.
    pub fn own() -> std::io::Result<Self> {
        let path = std::fs::read_link("/proc/self/exe")?;
        let file = std::fs::File::open("/proc/self/exe")?;
        Ok(Self {
            path,
            descriptor: Some(Arc::new(file)),
        })
    }

    /// The executable at `path`, opened now and bound from its descriptor
    /// as [`Self::own`] is.
    ///
    /// # Errors
    ///
    /// When it cannot be opened.
    pub fn opened(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let file = std::fs::File::open(&path)?;
        Ok(Self {
            path,
            descriptor: Some(Arc::new(file)),
        })
    }

    /// The executable at `path`, bound by that path at each launch: for a
    /// library's tests, which have no installed binary.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            descriptor: None,
        }
    }

    /// Where it was on the host when it was named or opened.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether it is bound from a descriptor rather than its path.
    #[must_use]
    pub fn has_descriptor(&self) -> bool {
        self.descriptor.is_some()
    }

    /// Whether a launch can bind it: always for one named by its path, and
    /// for one held by its descriptor while the name it was opened by
    /// still names it on disk, which bubblewrap needs to bind it (the
    /// module's "Where bubblewrap cannot").
    ///
    /// # Errors
    ///
    /// Why it cannot, in the person's terms.
    pub fn bindable(&self) -> Result<(), String> {
        use std::os::fd::AsRawFd as _;
        let Some(file) = &self.descriptor else {
            return Ok(());
        };
        let held = file
            .metadata()
            .map_err(|error| format!("the host's own executable cannot be read: {error}"))?;
        let named = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .and_then(std::fs::metadata)
            .is_ok_and(|now| now.dev() == held.dev() && now.ino() == held.ino());
        if !named {
            return Err(format!(
                "the oath this host runs, started from {}, was replaced or removed on disk, \
                 and bubblewrap binds a file from its descriptor only while the name it \
                 was opened by is on disk; no other build is bound in its place: restart \
                 the host to use the oath on disk (`oath daemon restart`)",
                self.path.display()
            ));
        }
        Ok(())
    }

    /// A descriptor of it for one launch, or `None` for one bound by its
    /// path.
    ///
    /// # Errors
    ///
    /// When the descriptor cannot be duplicated.
    pub fn descriptor_for_launch(&self) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
        self.descriptor
            .as_ref()
            .map(|file| file.try_clone().map(std::os::fd::OwnedFd::from))
            .transpose()
    }
}

impl From<PathBuf> for HostExecutable {
    fn from(path: PathBuf) -> Self {
        Self::at(path)
    }
}

impl From<&Path> for HostExecutable {
    fn from(path: &Path) -> Self {
        Self::at(path)
    }
}

impl From<&PathBuf> for HostExecutable {
    fn from(path: &PathBuf) -> Self {
        Self::at(path.clone())
    }
}

impl From<&str> for HostExecutable {
    fn from(path: &str) -> Self {
        Self::at(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An executable held by its descriptor is bindable while its file has a
    // name on disk, under another name too, and refused with the reason once
    // its last name is removed; one named by its path is always bindable, as
    // before.
    #[test]
    fn a_held_executable_is_bindable_only_while_its_file_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oath");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        let held = HostExecutable::opened(&path).unwrap();
        assert!(held.has_descriptor());
        assert_eq!(held.bindable(), Ok(()));
        let moved = dir.path().join("oath.moved");
        std::fs::rename(&path, &moved).unwrap();
        assert_eq!(held.bindable(), Ok(()), "renamed, it is still on disk");
        // A rename over the name it has now removes that name, though the
        // file lives on under another.
        let kept = dir.path().join("oath.kept");
        std::fs::hard_link(&moved, &kept).unwrap();
        std::fs::write(&path, b"another build").unwrap();
        std::fs::rename(&path, &moved).unwrap();
        let refused = held.bindable().unwrap_err();
        assert!(refused.contains("replaced or removed"), "{refused}");
        assert!(refused.contains("oath daemon restart"), "{refused}");
        // A file now at the name its link reads as, another, is not it.
        std::fs::write(dir.path().join("oath.moved (deleted)"), b"not the host").unwrap();
        assert!(held.bindable().is_err(), "another file at the link's name");
        assert!(held.descriptor_for_launch().unwrap().is_some());

        let named = HostExecutable::at(dir.path().join("gone"));
        assert!(!named.has_descriptor());
        assert_eq!(named.bindable(), Ok(()));
        assert!(named.descriptor_for_launch().unwrap().is_none());
    }
}
