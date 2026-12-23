//! The host's own executable, as a sandbox binds it.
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
//! file lives on under another name or none (found with bubblewrap 0.13.1).
//! A launch that needs such an executable is refused with the reason: the
//! build the host runs was replaced or removed on disk, and the host must be
//! restarted to use the one there.
//!
//! # A private copy of the running build
//!
//! A host told where to keep copies ([`HostExecutable::copying_into`]) binds
//! a private copy instead, once the name it opened no longer names the open
//! file: one copy of the running build,
//! read from the open descriptor itself, never by a name, into a `0700`
//! directory under the host's state directory, named by its content's digest
//! (`oath-<blake3>`), `0500`, synced, and checked byte for byte against the
//! descriptor's digest before use, then bound by its own descriptor. A copy
//! already there is used only after the same check; a mismatched one, or one
//! that is not this user's file, `0500`, with one name, is refused and never
//! repaired in place. Copies not of the running build are removed at a host's
//! start ([`HostExecutable::remove_other_copies`]). Any failure keeps the
//! refusal above, with its words: the host never binds another build in its
//! place, and the person is told to restart it ([`HostExecutable::bindable`]).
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
    /// Where a private copy of it is kept once its name no longer names
    /// it, and the copy in use, shared by every clone.
    copies: Option<Arc<Copies>>,
}

/// The directory private copies of a host's own executable are kept in,
/// and the one in use.
#[derive(Debug)]
struct Copies {
    dir: PathBuf,
    made: std::sync::Mutex<Option<Arc<std::fs::File>>>,
}

impl PartialEq for HostExecutable {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && match (&self.descriptor, &other.descriptor) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
            && match (&self.copies, &other.copies) {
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
            copies: None,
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
            copies: None,
        })
    }

    /// The same, keeping a private copy of it in `dir`, a directory of the
    /// host's own under its state directory, made `0700` where it is not
    /// there, once the name it was opened by no longer names it (the
    /// module's "A private copy of the running build").
    #[must_use]
    pub fn copying_into(mut self, dir: impl Into<PathBuf>) -> Self {
        self.copies = Some(Arc::new(Copies {
            dir: dir.into(),
            made: std::sync::Mutex::new(None),
        }));
        self
    }

    /// The executable at `path`, bound by that path at each launch: for a
    /// library's tests, which have no installed binary.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            descriptor: None,
            copies: None,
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
        self.bound_file().map(|_| ())
    }

    /// The file a launch binds: none for one named by its path; the held
    /// one while its name still names it; otherwise, for a host keeping
    /// copies, its private copy, made or checked now (the module's "A
    /// private copy of the running build").
    ///
    /// # Errors
    ///
    /// The refusal, in the person's terms, when neither can be bound.
    fn bound_file(&self) -> Result<Option<Arc<std::fs::File>>, String> {
        let Some(file) = &self.descriptor else {
            return Ok(None);
        };
        let held = file
            .metadata()
            .map_err(|error| format!("the host's own executable cannot be read: {error}"))?;
        if names(file, &held) {
            return Ok(Some(Arc::clone(file)));
        }
        let refusal = format!(
            "the oath this host runs, started from {}, was replaced or removed on disk, \
             and bubblewrap binds a file from its descriptor only while the name it \
             was opened by is on disk; no other build is bound in its place: restart \
             the host to use the oath on disk (`oath daemon restart`)",
            self.path.display()
        );
        let Some(copies) = &self.copies else {
            return Err(refusal);
        };
        let mut made = copies
            .made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(copy) = made.as_ref()
            && copy.metadata().is_ok_and(|now| names(copy, &now))
        {
            return Ok(Some(Arc::clone(copy)));
        }
        match private_copy(file, &copies.dir) {
            Ok(copy) => {
                let copy = Arc::new(copy);
                *made = Some(Arc::clone(&copy));
                Ok(Some(copy))
            }
            Err(why) => {
                tracing::warn!(%why, "no private copy of the host's own executable could be used");
                Err(refusal)
            }
        }
    }

    /// Remove from the copies' directory every copy not of the running
    /// build, at a host's start (the module's "A private copy of the
    /// running build"): each `oath-<digest>` but the running build's, and
    /// each copy left part written. The running build is read for its
    /// digest only where there is something to judge. Returns how many
    /// were removed.
    ///
    /// # Errors
    ///
    /// When the directory cannot be listed, or the running build read.
    pub fn remove_other_copies(&self) -> std::io::Result<usize> {
        let (Some(file), Some(copies)) = (&self.descriptor, &self.copies) else {
            return Ok(0);
        };
        let entries = match std::fs::read_dir(&copies.dir) {
            Ok(entries) => entries.collect::<std::io::Result<Vec<_>>>()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let ours: Vec<_> = entries
            .into_iter()
            .filter(|entry| {
                entry.file_name().to_str().is_some_and(|name| {
                    name.starts_with(COPY_PREFIX) || name.starts_with(PART_PREFIX)
                })
            })
            .collect();
        if ours.is_empty() {
            return Ok(0);
        }
        let running = copy_name(&digest_of(file)?);
        let mut removed = 0;
        for entry in ours {
            if entry.file_name().to_str() == Some(running.as_str()) {
                continue;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                std::fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// A descriptor of it for one launch, or `None` for one bound by its
    /// path.
    ///
    /// # Errors
    ///
    /// When the descriptor cannot be duplicated.
    pub fn descriptor_for_launch(&self) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
        self.bound_file()
            .map_err(std::io::Error::other)?
            .map(|file| file.try_clone().map(std::os::fd::OwnedFd::from))
            .transpose()
    }
}

/// A private copy's name's beginning, before its digest.
const COPY_PREFIX: &str = "oath-";

/// The beginning of the name of a copy being written.
const PART_PREFIX: &str = ".oath-";

/// The copy's name for the build whose digest is `digest`.
fn copy_name(digest: &blake3::Hash) -> String {
    format!("{COPY_PREFIX}{}", digest.to_hex())
}

/// Whether `file`'s `/proc/self/fd` link, the name it was opened by, still
/// names it, `held` its metadata: what bubblewrap needs to bind it from its
/// descriptor.
fn names(file: &std::fs::File, held: &std::fs::Metadata) -> bool {
    use std::os::fd::AsRawFd as _;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .and_then(std::fs::metadata)
        .is_ok_and(|now| now.dev() == held.dev() && now.ino() == held.ino())
}

/// The digest of `file`'s whole content, read from its descriptor by
/// position, so no offset it shares is moved.
fn digest_of(file: &std::fs::File) -> std::io::Result<blake3::Hash> {
    use std::os::unix::fs::FileExt as _;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut at = 0_u64;
    loop {
        let n = file.read_at(&mut buffer, at)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        at += n as u64;
    }
    Ok(hasher.finalize())
}

/// The private copy of the build `file` holds, in `dir`: the one there,
/// checked, or one made now from the descriptor and checked (the module's
/// "A private copy of the running build").
fn private_copy(file: &std::fs::File, dir: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{DirBuilderExt as _, FileExt as _, OpenOptionsExt as _};
    let digest = digest_of(file).map_err(|e| format!("the running build cannot be read: {e}"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{} cannot be made: {e}", dir.display()))?;
    private_directory(dir)?;
    let at = dir.join(copy_name(&digest));
    if let Some(copy) = checked_copy(&at, &digest)? {
        return Ok(copy);
    }
    let part = dir.join(format!(
        "{PART_PREFIX}{}.{}.part",
        digest.to_hex(),
        std::process::id()
    ));
    let written = (|| -> std::io::Result<()> {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&part)?;
        let mut buffer = vec![0_u8; 1 << 20];
        let mut from = 0_u64;
        loop {
            let n = file.read_at(&mut buffer, from)?;
            if n == 0 {
                break;
            }
            std::io::Write::write_all(&mut out, &buffer[..n])?;
            from += n as u64;
        }
        out.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o500))?;
        out.sync_all()
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&part);
        return Err(format!(
            "a copy cannot be written in {}: {error}",
            dir.display()
        ));
    }
    // Into its place, never over another: one made meanwhile is checked as
    // any found there is.
    let placed = rustix::fs::renameat_with(
        rustix::fs::CWD,
        &part,
        rustix::fs::CWD,
        &at,
        rustix::fs::RenameFlags::NOREPLACE,
    );
    if let Err(errno) = placed {
        let _ = std::fs::remove_file(&part);
        if errno != rustix::io::Errno::EXIST {
            return Err(format!(
                "a copy cannot be put in place in {}: {}",
                dir.display(),
                std::io::Error::from(errno)
            ));
        }
    }
    if let Ok(directory) = std::fs::File::open(dir) {
        let _ = directory.sync_all();
    }
    checked_copy(&at, &digest)?.ok_or_else(|| format!("the copy at {} is gone", at.display()))
}

/// Whether `dir` is a directory of this user's alone, not a link, made so
/// where it is open to others.
fn private_directory(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
    if !metadata.is_dir() || metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!(
            "{} is not a directory of this user's own",
            dir.display()
        ));
    }
    if metadata.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{} cannot be made private: {e}", dir.display()))?;
    }
    Ok(())
}

/// The copy at `at`, opened without following a link, when it is this
/// user's regular file, `0500`, with one name, holding exactly the build
/// whose digest is `digest`; `None` when nothing is there.
///
/// # Errors
///
/// When something else is there: refused, and never repaired in place.
fn checked_copy(at: &Path, digest: &blake3::Hash) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(at);
    let copy = match opened {
        Ok(copy) => copy,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "the copy at {} cannot be opened: {error}",
                at.display()
            ));
        }
    };
    let refused = || {
        format!(
            "the copy at {} is not the running build's own, and is never repaired in place",
            at.display()
        )
    };
    let metadata = copy.metadata().map_err(|_| refused())?;
    let own = metadata.is_file()
        && metadata.uid() == rustix::process::geteuid().as_raw()
        && metadata.mode() & 0o7777 == 0o500
        && metadata.nlink() == 1;
    if !own || digest_of(&copy).map_err(|_| refused())? != *digest {
        return Err(refused());
    }
    Ok(Some(copy))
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
        // And no launch is given its descriptor either, with no copy to bind in
        // its place.
        assert!(held.descriptor_for_launch().is_err());

        let named = HostExecutable::at(dir.path().join("gone"));
        assert!(!named.has_descriptor());
        assert_eq!(named.bindable(), Ok(()));
        assert!(named.descriptor_for_launch().unwrap().is_none());
    }

    fn replaced(dir: &Path) -> (PathBuf, HostExecutable, PathBuf) {
        let path = dir.join("oath");
        std::fs::write(&path, b"#!/bin/sh\necho THE-RUNNING-BUILD\n").unwrap();
        let copies = dir.join("state/executables");
        let held = HostExecutable::opened(&path).unwrap().copying_into(&copies);
        (path, held, copies)
    }

    fn content_of(fd: std::os::fd::OwnedFd) -> Vec<u8> {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut bytes).unwrap();
        bytes
    }

    // No copy is made while the name the host opened still names its file; once
    // a rename over it takes the name, a launch binds one private copy of the
    // running build, read from the descriptor, `0500` in a `0700` directory,
    // named by its digest, and every later launch the same one.
    #[test]
    fn a_replaced_executable_is_bound_from_a_private_copy_of_the_running_build() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (path, held, copies) = replaced(dir.path());
        assert_eq!(held.bindable(), Ok(()));
        assert!(content_of(held.descriptor_for_launch().unwrap().unwrap()).ends_with(b"BUILD\n"));
        assert!(!copies.exists(), "no copy while the name names it");
        std::fs::write(dir.path().join("new"), b"#!/bin/sh\necho ANOTHER-BUILD\n").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        assert_eq!(held.bindable(), Ok(()));
        let bound = content_of(held.descriptor_for_launch().unwrap().unwrap());
        assert_eq!(bound, b"#!/bin/sh\necho THE-RUNNING-BUILD\n");
        let made: Vec<_> = std::fs::read_dir(&copies)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(made.len(), 1, "{made:?}");
        let name = made[0].file_name().unwrap().to_str().unwrap().to_owned();
        assert_eq!(
            name,
            copy_name(&blake3::hash(b"#!/bin/sh\necho THE-RUNNING-BUILD\n"))
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&made[0]), 0o500);
        assert_eq!(mode(&copies), 0o700);
        let inode = std::fs::metadata(&made[0]).unwrap().ino();
        held.bindable().unwrap();
        assert_eq!(
            std::fs::metadata(&made[0]).unwrap().ino(),
            inode,
            "the same copy"
        );
        // A clone shares it.
        assert_eq!(held.clone().bindable(), Ok(()));
        // A copy whose name is gone is made again, never bound by a name
        // bubblewrap cannot resolve.
        std::fs::remove_file(&made[0]).unwrap();
        assert_eq!(held.bindable(), Ok(()));
        assert!(made[0].exists(), "made again");
    }

    // The copies' directory is the host's own alone: one open to others is
    // tightened, and one that is a link refuses every copy.
    #[test]
    fn the_copies_directory_is_the_hosts_alone_and_never_a_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (path, held, copies) = replaced(dir.path());
        std::fs::create_dir_all(&copies).unwrap();
        std::fs::set_permissions(&copies, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("new"), b"another").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        assert_eq!(held.bindable(), Ok(()));
        assert_eq!(
            std::fs::metadata(&copies).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let dir = tempfile::tempdir().unwrap();
        let (path, held, copies) = replaced(dir.path());
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(copies.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &copies).unwrap();
        std::fs::write(dir.path().join("new"), b"another").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        assert!(held.bindable().is_err());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    // A copy already at the running build's name is used only once it is
    // checked; one tampered with, open to more than its owner's read and
    // execute, or with a second name, is refused with the refusal's own words
    // and never repaired in place.
    #[test]
    fn a_copy_tampered_with_is_refused_and_never_repaired() {
        use std::os::unix::fs::PermissionsExt as _;
        let running = b"#!/bin/sh\necho THE-RUNNING-BUILD\n";
        for (content, mode, linked) in [
            (&b"#!/bin/sh\necho TAMPERED\n"[..], 0o500, false),
            (&running[..], 0o700, false),
            (&running[..], 0o500, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (path, held, copies) = replaced(dir.path());
            std::fs::create_dir_all(&copies).unwrap();
            let at = copies.join(copy_name(&blake3::hash(running)));
            std::fs::write(&at, content).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
            if linked {
                std::fs::hard_link(&at, dir.path().join("second-name")).unwrap();
            }
            std::fs::write(dir.path().join("new"), b"another").unwrap();
            std::fs::rename(dir.path().join("new"), &path).unwrap();
            let refused = held.bindable().unwrap_err();
            assert!(refused.contains("replaced or removed"), "{refused}");
            assert!(refused.contains("oath daemon restart"), "{refused}");
            assert!(held.descriptor_for_launch().is_err());
            assert_eq!(std::fs::read(&at).unwrap(), content, "never repaired");
        }
        // One that checks is used.
        let dir = tempfile::tempdir().unwrap();
        let (path, held, copies) = replaced(dir.path());
        std::fs::create_dir_all(&copies).unwrap();
        let at = copies.join(copy_name(&blake3::hash(running)));
        std::fs::write(&at, running).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(held.bindable(), Ok(()));
    }

    // At a host's start every copy not of the running build is removed, a part
    // written among them, the running build's kept.
    #[test]
    fn copies_of_another_build_are_removed_at_a_hosts_start() {
        let dir = tempfile::tempdir().unwrap();
        let (_, held, copies) = replaced(dir.path());
        assert_eq!(held.remove_other_copies().unwrap(), 0, "no directory yet");
        std::fs::create_dir_all(&copies).unwrap();
        let own = copies.join(copy_name(&blake3::hash(
            b"#!/bin/sh\necho THE-RUNNING-BUILD\n",
        )));
        for name in [
            own.clone(),
            copies.join("oath-0123"),
            copies.join(".oath-0123.9.part"),
        ] {
            std::fs::write(name, b"x").unwrap();
        }
        std::fs::write(copies.join("not-a-copy"), b"kept").unwrap();
        assert_eq!(held.remove_other_copies().unwrap(), 2);
        assert!(own.exists());
        assert!(copies.join("not-a-copy").exists());
        assert!(!copies.join("oath-0123").exists());
        assert_eq!(HostExecutable::at(&own).remove_other_copies().unwrap(), 0);
    }
}
