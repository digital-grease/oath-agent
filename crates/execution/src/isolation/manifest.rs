//! Reading a workspace's content manifest from disk.
//!
//! A scan walks a directory without following a link, records every regular
//! file's content hash and executable bit, and lists the path of anything that
//! is neither a regular file nor a directory. Anything named `.git` or `.oath`,
//! in any case and at any depth, is skipped and nothing inside it is read: Git
//! metadata and a root's policy files are never part of a workspace's content
//! as a change set sees it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::workspace::{
    ManifestEntry, WorkspaceManifest, check_workspace_path, is_protected_name,
};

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

fn digest(hash: blake3::Hash) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, hash.as_bytes().to_vec())
        .expect("a BLAKE3 hash is 32 bytes")
}

/// The content hash of the file at `path`, read in pieces.
///
/// # Errors
///
/// Returns the I/O error that stopped the read.
pub fn hash_file(path: &Path) -> std::io::Result<ContentDigest> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(digest(hasher.finalize()))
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

/// What is at `path`, without following a link.
///
/// # Errors
///
/// Returns an I/O error other than the path not existing.
pub fn file_state(path: &Path) -> std::io::Result<FileState> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileState::Absent);
        }
        Err(error) => return Err(error),
    };
    let kind = metadata.file_type();
    if kind.is_dir() {
        Ok(FileState::Directory)
    } else if kind.is_file() {
        Ok(FileState::File {
            hash: hash_file(path)?,
            executable: metadata.permissions().mode() & 0o111 != 0,
        })
    } else {
        Ok(FileState::Other)
    }
}

/// The manifest of the directory at `root`.
///
/// A name that is not UTF-8 cannot be written in a manifest and is listed among
/// the other entries under its lossy spelling, so that a change involving it is
/// refused rather than carried under a name that is not its own.
///
/// # Errors
///
/// Returns the I/O error that stopped the walk.
pub fn scan(root: &Path) -> std::io::Result<WorkspaceManifest> {
    let mut manifest = WorkspaceManifest {
        files: BTreeMap::new(),
        others: BTreeSet::new(),
    };
    walk(root, "", &mut manifest)?;
    Ok(manifest)
}

fn walk(directory: &Path, prefix: &str, manifest: &mut WorkspaceManifest) -> std::io::Result<()> {
    // An error says which path it met, so a view that cannot be read can be
    // told which of its files to fix.
    let at = |path: &str| {
        let path = if path.is_empty() { "." } else { path }.to_owned();
        move |error: std::io::Error| std::io::Error::new(error.kind(), format!("{path}: {error}"))
    };
    for entry in std::fs::read_dir(directory).map_err(at(prefix))? {
        let entry = entry.map_err(at(prefix))?;
        let name = entry.file_name();
        if skipped(&name) {
            continue;
        }
        let (name, readable) = match name.to_str() {
            Some(name) => (name.to_owned(), true),
            None => (name.to_string_lossy().into_owned(), false),
        };
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let kind = entry.file_type().map_err(at(&path))?;
        if !readable || check_workspace_path(&path).is_err() {
            manifest.others.insert(path);
        } else if kind.is_dir() {
            walk(&entry.path(), &path, manifest)?;
        } else if kind.is_file() {
            let metadata = entry.metadata().map_err(at(&path))?;
            let hash = hash_file(&entry.path()).map_err(at(&path))?;
            manifest.files.insert(
                path,
                ManifestEntry {
                    hash,
                    executable: metadata.permissions().mode() & 0o111 != 0,
                },
            );
        } else {
            manifest.others.insert(path);
        }
    }
    Ok(())
}

/// The digest of a manifest, which is the revision of the workspace it
/// describes.
#[must_use]
pub fn revision(manifest: &WorkspaceManifest) -> ContentDigest {
    hash_bytes(&manifest.canonical_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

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
