//! Reading a workspace's content manifest from disk.
//!
//! A scan walks a directory without following a link, records every regular
//! file's content hash and executable bit, and lists the path of anything that
//! is neither a regular file nor a directory. Anything named `.git` or `.oath`,
//! in any case and at any depth, is skipped and nothing inside it is read: Git
//! metadata and a root's policy files are never part of a workspace's content
//! as a change set sees it.
//!
//! A scan is the host's walk of a tree a process can write ([`super::walk`]):
//! through handles, judging each entry on its parent's handle and each file on
//! its own, never following a link out of the folder or blocking on a FIFO, and
//! bounded in bytes, entries and time, past which it says it is partial. And a
//! secret path is left out, and with it any other name of a secret file: a
//! manifest, and so a change set, never carries one, nor a stored manifest its
//! content's hash.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::workspace::{
    ManifestEntry, WorkspaceManifest, check_workspace_path, is_protected_name,
};

use super::handles::{DIRECTORY, Tree, hash_within};
use super::walk::{self, Admit, Bounds, Budget, Partial, TooLarge, Visitor};

/// Whether an entry named `name` is skipped, at every depth, by a scan and by
/// a copy.
pub(crate) fn skipped(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(is_protected_name)
}

/// The content hash of `bytes`, as every manifest and change set writes it.
#[must_use]
pub fn hash_bytes(bytes: &[u8]) -> ContentDigest {
    digest(blake3::hash(bytes))
}

pub(crate) fn digest(hash: blake3::Hash) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, hash.as_bytes().to_vec())
        .expect("a BLAKE3 hash is 32 bytes")
}

/// What is at a workspace path right now, as far as a change set can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// Nothing.
    Absent,
    /// A directory. Never what a change set expects at a file's path: a
    /// publish writes a file there only once the change set's own deletions
    /// have emptied it.
    Directory,
    /// A regular file.
    File {
        /// Its content hash.
        hash: ContentDigest,
        /// Whether it is executable.
        executable: bool,
    },
    /// Something that is not a regular file: a link, a device, a socket.
    Other,
}

/// A manifest, and why its walk stopped short of the whole folder, if it
/// did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    /// What the walk found.
    pub manifest: WorkspaceManifest,
    /// Why it is partial: `None` when the walk was whole.
    pub partial: Option<Partial>,
}

/// The manifest of the directory at `root`, whole.
///
/// A name that is not UTF-8 cannot be written in a manifest and is listed among
/// the other entries under its lossy spelling, so that a change involving it is
/// refused rather than carried under a name that is not its own.
///
/// # Errors
///
/// Returns the I/O error that stopped the walk, and [`TooLarge`] as an I/O
/// error ([`TooLarge::of`]) when the folder is past [`Bounds::HOST`]: a
/// manifest is never taken for whole when it is not.
pub fn scan(root: &Path) -> std::io::Result<WorkspaceManifest> {
    let scanned = scan_within(root, Bounds::HOST)?;
    match scanned.partial {
        None => Ok(scanned.manifest),
        Some(partial) => Err(TooLarge(partial).into_io()),
    }
}

/// The manifest of the directory at `root`, walked within `bounds`
/// ([`super::walk`]): each directory opened from its parent's handle without
/// following a link, each entry judged on its parent's handle without
/// following it, and each regular file opened without following a link and
/// without blocking, judged a regular file on its handle and hashed at most
/// to its size when it was opened. A FIFO, a socket, a link, or anything
/// swapped in for a file after the listing is listed among the others and
/// never read; a directory swapped for a link is never entered. Past a
/// bound the walk stops, and the manifest is partial.
///
/// # Errors
///
/// Returns the I/O error that stopped the walk, naming the path it met.
pub fn scan_within(root: &Path, bounds: Bounds) -> std::io::Result<Scanned> {
    scan_with(root, bounds, &std::sync::Arc::default())
}

/// As [`scan_within`], leaving out what `secrets` takes for a secret path,
/// and any other name of a secret file.
///
/// # Errors
///
/// As [`scan_within`].
pub fn scan_with(
    root: &Path,
    bounds: Bounds,
    secrets: &std::sync::Arc<crate::secret_paths::SecretRules>,
) -> std::io::Result<Scanned> {
    scan_leaving(root, bounds, secrets, None)
}

/// As [`scan_with`], without what `leaving` finds Git ignores and does not
/// track, none of which is walked.
///
/// # Errors
///
/// As [`scan_within`], and where Git does not answer.
pub(super) fn scan_leaving(
    root: &Path,
    bounds: Bounds,
    secrets: &std::sync::Arc<crate::secret_paths::SecretRules>,
    leaving: Option<&mut super::git::LeftOut>,
) -> std::io::Result<Scanned> {
    let tree = Tree::open(root)?;
    let start = rustix::fs::openat(tree.root(), c".", DIRECTORY, rustix::fs::Mode::empty())?;
    let mut scanning = Scanning {
        manifest: WorkspaceManifest {
            files: BTreeMap::new(),
            others: BTreeSet::new(),
        },
        secrets: crate::secret_paths::SecretJudge::new(std::sync::Arc::clone(secrets)),
        linked: Vec::new(),
        secret_files: std::collections::HashSet::new(),
        leaving,
    };
    let mut budget = Budget::new(bounds);
    walk::walk(
        "scan",
        &tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        &mut scanning,
    )?;
    let Scanning {
        mut manifest,
        linked,
        secret_files,
        ..
    } = scanning;
    for (path, identity) in linked {
        if secret_files.contains(&identity) {
            manifest.files.remove(&path);
        }
    }
    Ok(Scanned {
        manifest,
        partial: budget.stopped(),
    })
}

/// A manifest being made by a walk.
struct Scanning<'a> {
    manifest: WorkspaceManifest,
    /// What is a secret path, left out.
    secrets: crate::secret_paths::SecretJudge,
    /// Each file with more than one name, by its path and identity.
    linked: Vec<(String, (u64, u64))>,
    /// Each secret file with more than one name, by identity: its other
    /// names are left out too.
    secret_files: std::collections::HashSet<(u64, u64)>,
    /// What Git ignores and does not track, asked as it is listed.
    leaving: Option<&'a mut super::git::LeftOut>,
}

/// `shown` as a manifest writes it, `/`-separated: each of its
/// components, lossily, joined by `/`, written into one string.
pub(crate) fn written(shown: &Path) -> String {
    let mut out = String::with_capacity(shown.as_os_str().len());
    for (n, name) in shown.iter().enumerate() {
        if n > 0 {
            out.push('/');
        }
        out.push_str(&name.to_string_lossy());
    }
    out
}

impl Visitor for Scanning<'_> {
    fn admit(&mut self, name: &OsStr, shown: &Path) -> Admit {
        if skipped(name)
            || self
                .leaving
                .as_ref()
                .is_some_and(|asked| asked.holds(&written(shown)))
        {
            return Admit::Skip;
        }
        if name.to_str().is_none() || check_workspace_path(&written(shown)).is_err() {
            Admit::Other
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
            Some(asked) => asked.listed(shown, names),
            None => Ok(()),
        }
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        let path = written(shown);
        if self.secrets.is_secret(&path) {
            // Left out, never read; its identity kept when it has another
            // name, which is left out too.
            if let Ok(stat) = rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                && stat.st_nlink > 1
            {
                self.secret_files.insert(super::handles::identity(&stat));
            }
            return Ok(());
        }
        let Some((file, stat)) = walk::open_regular(dir, name).map_err(|e| walk::at(shown, e))?
        else {
            self.manifest.others.insert(path);
            return Ok(());
        };
        if stat.st_nlink > 1 {
            self.linked
                .push((path.clone(), super::handles::identity(&stat)));
        }
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if !budget.bytes(size) {
            return Ok(());
        }
        let Some(hash) =
            hash_within(file, size, || budget.in_time()).map_err(|e| walk::at(shown, e))?
        else {
            return Ok(());
        };
        self.manifest.files.insert(
            path,
            ManifestEntry {
                hash,
                executable: stat.st_mode & 0o111 != 0,
            },
        );
        Ok(())
    }

    fn other(&mut self, shown: &Path) -> std::io::Result<()> {
        self.manifest.others.insert(written(shown));
        Ok(())
    }
}

/// The digest of a manifest, which is the revision of the workspace it
/// describes.
#[must_use]
pub fn revision(manifest: &WorkspaceManifest) -> ContentDigest {
    hash_bytes(&manifest.canonical_bytes())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    // A path is written in one string exactly as its components joined by `/`
    // wrote it, a root, a `.`, a doubled separator and a name that is not UTF-8
    // among them.
    #[test]
    fn a_path_is_written_as_its_components_joined() {
        use std::os::unix::ffi::OsStrExt as _;
        let before = |shown: &Path| {
            shown
                .iter()
                .map(|name| name.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        };
        let odd = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"a/\xff\xfe/b"));
        for shown in [
            Path::new(""),
            Path::new("a"),
            Path::new("a/b/c.rs"),
            Path::new("/abs/x"),
            Path::new("a/./b"),
            Path::new("a//b/"),
            Path::new("./a"),
            Path::new("ключ/файл"),
            odd.as_path(),
        ] {
            assert_eq!(written(shown), before(shown), "{shown:?}");
        }
    }

    #[test]
    fn a_scan_skips_git_metadata_and_policy_in_any_case_at_every_depth_and_follows_no_link() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]").unwrap();
        std::fs::create_dir_all(root.join("vendor/lib/.git")).unwrap();
        std::fs::write(root.join("vendor/lib/.git/HEAD"), "ref").unwrap();
        // In any case, and the policy directory alike.
        std::fs::create_dir_all(root.join("vendor/.GIT/hooks")).unwrap();
        std::fs::write(root.join("vendor/.GIT/hooks/post-checkout"), "x").unwrap();
        std::fs::create_dir_all(root.join(".oath/policies")).unwrap();
        std::fs::write(root.join(".oath/policies/allow.toml"), "x").unwrap();
        std::fs::create_dir_all(root.join("GIT~1")).unwrap();
        std::fs::write(root.join("GIT~1/config"), "x").unwrap();
        std::fs::write(root.join("vendor/lib/a.rs"), "a").unwrap();
        std::fs::write(root.join("run.sh"), "#!/bin/sh").unwrap();
        std::fs::set_permissions(root.join("run.sh"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();

        let manifest = scan(root).unwrap();
        let files: Vec<&str> = manifest.files.keys().map(String::as_str).collect();
        assert_eq!(files, ["run.sh", "vendor/lib/a.rs"]);
        assert!(manifest.files["run.sh"].executable);
        assert!(!manifest.files["vendor/lib/a.rs"].executable);
        assert_eq!(
            manifest
                .others
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["escape"],
            "a link is listed and never followed"
        );
        assert_eq!(manifest.files["vendor/lib/a.rs"].hash, hash_bytes(b"a"));
    }

    // A secret path, and any other name of a secret file, is left out of a
    // manifest, so no stored manifest holds its content's hash.
    #[test]
    fn a_scan_leaves_out_a_secret_path_and_its_other_names() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "TOKEN=1").unwrap();
        std::fs::hard_link(dir.path().join(".env"), dir.path().join("plain.txt")).unwrap();
        std::fs::write(dir.path().join("a.rs"), "a").unwrap();
        let manifest = scan(dir.path()).unwrap();
        let files: Vec<&str> = manifest.files.keys().map(String::as_str).collect();
        assert_eq!(files, ["a.rs"]);
    }

    #[test]
    fn a_revision_changes_with_content_and_with_the_executable_bit() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "1").unwrap();
        let first = revision(&scan(dir.path()).unwrap());
        assert_eq!(first, revision(&scan(dir.path()).unwrap()));
        std::fs::set_permissions(dir.path().join("a"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let second = revision(&scan(dir.path()).unwrap());
        assert_ne!(first, second);
        std::fs::write(dir.path().join("a"), "2").unwrap();
        assert_ne!(second, revision(&scan(dir.path()).unwrap()));
    }
}
