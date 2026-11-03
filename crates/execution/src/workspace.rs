//! Resolving a workspace-relative path to a real one.
//!
//! # What this is not
//!
//! It is not workspace isolation, and it is not a sandbox. The design views and
//! [`oath_core::workspace::WorkspaceChangeSet`] publishing are
//! [`crate::isolation`]'s, and the OS enforcement plane is [`crate::sandbox`]'s
//! (two planes and this is neither).
//!
//! It is the containment rule for whichever directory a capability is given,
//! a root or a view: a path that resolves outside it does not resolve at all.
//!
//! # Why containment is judged by walking handles
//!
//! Textual `..` stripping is not containment. A symlink inside the workspace
//! pointing at `/etc` is a path that looks contained and is not, and the only
//! way to tell is to ask the filesystem what the path actually names. That
//! asking was `canonicalize` and a prefix comparison on the real path, and
//! every tool then opened the path again by its name, which a process writing
//! the same folder could swap for a link in between. Since then a path is
//! resolved by walking it from the root's handle one component at a time,
//! following a link the host reads itself and keeping it only while it stays
//! inside the root ([`crate::isolation`]'s handle resolver), and the file tools
//! act through the handles that walk held. [`WorkspaceRoot::resolve`] answers
//! with the same walk, for a caller that only needs to know where a path lands.

use std::path::{Component, Path, PathBuf};

use crate::error::{CapabilityError, CapabilityResult};
use crate::isolation::handles::{Tree, Unresolved};

/// One workspace view's root directory.
#[derive(Debug, Clone)]
pub struct WorkspaceRoot {
    root: PathBuf,
}

impl WorkspaceRoot {
    /// Open `root`, resolving it to a real directory.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::PathNotFound`] if `root` does not exist and
    /// [`CapabilityError::InvalidArguments`] if it is not a directory.
    pub fn open(root: impl AsRef<Path>) -> CapabilityResult<Self> {
        let raw = root.as_ref();
        let canonical = raw
            .canonicalize()
            .map_err(|_| CapabilityError::PathNotFound {
                path: raw.display().to_string(),
            })?;
        if !canonical.is_dir() {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("{} is not a directory", raw.display()),
            });
        }
        Ok(Self { root: canonical })
    }

    /// The canonical root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Resolve a workspace-relative path.
    ///
    /// The target need not exist. The path is walked from the root's handle
    /// one component at a time, each opened without following a link, and a
    /// symlink is followed by the walk itself only while it lands back inside
    /// the root. What it returns is a name, for a caller that only needs to know
    /// where a path lands; the file tools act through the walk's handles
    /// instead.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::PathOutsideWorkspace`] for an absolute path, a
    /// path containing a root or prefix component, a path that resolves outside
    /// the root by any route including a symlink, and a **dangling** symlink —
    /// whose target cannot be checked at all, so following it would be writing
    /// somewhere nobody has verified.
    pub fn resolve(&self, relative: &str) -> CapabilityResult<PathBuf> {
        let tree = Tree::open(&self.root).map_err(|source| CapabilityError::Io {
            path: relative.to_owned(),
            source,
        })?;
        let resolved = tree
            .resolve(relative)
            .map_err(|error| unresolved(relative, error))?;
        Ok(resolved.host_path())
    }

    /// The content hash of the regular file `relative` names now, as a read
    /// of it would report it, or `None` when nothing is there: resolved and
    /// opened through handles as the file tools open one, judged a regular file
    /// on its handle, and hashed at most to its size when it was opened, for a
    /// host that compares a patch's files with its dispatch mark at its next
    /// start.
    ///
    /// # Errors
    ///
    /// Returns the resolution's errors, and an error for a path through
    /// something that is no directory, a directory, and anything that is not
    /// a regular file, none of which a patch wrote.
    pub fn file_hash(&self, relative: &str) -> CapabilityResult<Option<String>> {
        let tree = Tree::open(&self.root).map_err(|source| CapabilityError::Io {
            path: relative.to_owned(),
            source,
        })?;
        let resolved = tree
            .resolve(relative)
            .map_err(|error| unresolved(relative, error))?;
        if resolved.blocked() || resolved.is_directory() {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("{relative} is not a file"),
            });
        }
        if !resolved.exists() {
            return Ok(None);
        }
        let Some((file, stat)) = resolved
            .open_read()
            .map_err(|error| unresolved(relative, error))?
        else {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!("{relative} is not a regular file"),
            });
        };
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        let hash = crate::isolation::handles::hash_open(file, size).map_err(|source| {
            CapabilityError::Io {
                path: relative.to_owned(),
                source,
            }
        })?;
        Ok(Some(hash.to_string()))
    }

    /// Whether `relative` names anything inside Git's own metadata.
    ///
    /// "Arbitrary write access to source files MUST NOT automatically imply
    /// unrestricted `.git` mutation. Git metadata, hooks, config, and similar
    /// paths SHOULD be separately controlled or protected."
    ///
    /// This build has no second capability to control it *with*: the
    /// `workspace.git_mutate` capability that would express "may mutate
    /// repository metadata" arrives workspace Git operations, deriving a `git.*`
    /// namespace from a tool name. So this build takes the other half: `.git` is
    /// *protected*, and mutation through the filesystem capability is refused
    /// outright.
    ///
    /// Reading is not refused. Normative sentence is about write access, and
    /// refusing to read `.git` would stop an agent answering ordinary questions
    /// about the repository it is working in.
    ///
    /// This covers the filesystem capability, at any depth. A command run
    /// through `process.exec` meets it for the workspace's own `.git`, which
    /// the sandbox mounts read-only whenever the workspace is writable, and
    /// covers even where none exists yet. A *nested* repository's `.git` is not
    /// separately mounted, which as not yet built: the filesystem capability
    /// refuses it and a process does not.
    ///
    /// The name is matched without regard to ASCII case, and so is its 8.3
    /// short form `git~N`: on a filesystem that folds case, `.GIT` is `.git`.
    #[must_use]
    pub fn is_git_metadata(relative: &str) -> bool {
        has_component(relative, oath_core::workspace::is_git_name)
    }

    /// Whether `relative` names anything inside a project's policy
    /// configuration, `.oath`.
    ///
    /// Protected as `.git` is, and for a stronger reason: a policy file the
    /// agent could write would be repository text granting authority
    /// (invariant 10). Only the root's `.oath` is read, and every depth is
    /// refused, as for `.git`, so that the rule is the same wherever a root
    /// happens to be.
    #[must_use]
    pub fn is_policy_configuration(relative: &str) -> bool {
        has_component(relative, oath_core::workspace::is_oath_name)
    }

    /// Whether the filesystem capability refuses to mutate `relative`:
    /// [`Self::is_git_metadata`] or [`Self::is_policy_configuration`].
    #[must_use]
    pub fn is_protected(relative: &str) -> bool {
        Self::is_git_metadata(relative) || Self::is_policy_configuration(relative)
    }

    /// The workspace-relative form of `path`, if it is inside the root.
    ///
    /// Rendered with `/` separators so a path in an event payload or a tool
    /// result reads the same on every platform.
    #[must_use]
    pub fn relativize(&self, path: &Path) -> Option<String> {
        let stripped = path.strip_prefix(&self.root).ok()?;
        let parts: Vec<String> = stripped
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        Some(parts.join("/"))
    }
}

/// A path that did not resolve through handles, as the error a capability
/// call gives: one changed between its resolution and its use is a changed
/// precondition, nothing read or written.
pub(crate) fn unresolved(path: &str, error: Unresolved) -> CapabilityError {
    match error {
        Unresolved::Empty => CapabilityError::InvalidArguments {
            detail: "an empty path names nothing".to_owned(),
        },
        Unresolved::Outside => CapabilityError::PathOutsideWorkspace {
            path: path.to_owned(),
        },
        Unresolved::Changed => CapabilityError::PatchConflict {
            path: path.to_owned(),
            detail: crate::capability::filesystem::CHANGED_SINCE_RESOLVED.to_owned(),
        },
        Unresolved::Io(source) if source.kind() == std::io::ErrorKind::NotFound => {
            CapabilityError::PathNotFound {
                path: path.to_owned(),
            }
        }
        Unresolved::Io(source) => CapabilityError::Io {
            path: path.to_owned(),
            source,
        },
    }
}

/// Whether any component of `relative` satisfies `matches`, one of core's
/// protected-name tests, which fold ASCII case and know the 8.3 short forms.
fn has_component(relative: &str, matches: fn(&str) -> bool) -> bool {
    Path::new(relative).components().any(|component| {
        matches!(component, Component::Normal(name) if name.to_str().is_some_and(matches))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> (tempfile::TempDir, WorkspaceRoot) {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "fn main() {}\n").unwrap();
        let root = WorkspaceRoot::open(dir.path()).expect("open");
        (dir, root)
    }

    #[test]
    fn an_ordinary_relative_path_resolves_under_the_root() {
        let (_dir, root) = workspace();
        let resolved = root.resolve("src/lib.rs").unwrap();
        assert!(resolved.starts_with(root.path()));
        assert_eq!(root.relativize(&resolved).as_deref(), Some("src/lib.rs"));
    }

    #[test]
    fn a_path_that_does_not_exist_yet_still_resolves() {
        // Creating a file has to be checkable, and the check must be as strict
        // as the one for reading.
        let (_dir, root) = workspace();
        let resolved = root.resolve("src/new/deeper/file.rs").unwrap();
        assert!(resolved.starts_with(root.path()));
        assert!(!resolved.exists());
    }

    #[test]
    fn parent_traversal_is_refused() {
        let (_dir, root) = workspace();
        for escape in [
            "../outside.txt",
            "src/../../outside.txt",
            "./../../etc/passwd",
        ] {
            assert!(
                matches!(
                    root.resolve(escape),
                    Err(CapabilityError::PathOutsideWorkspace { .. })
                ),
                "{escape} must not resolve"
            );
        }
    }

    #[test]
    fn an_absolute_path_is_refused() {
        let (_dir, root) = workspace();
        for absolute in ["/etc/passwd", "/tmp"] {
            assert!(matches!(
                root.resolve(absolute),
                Err(CapabilityError::PathOutsideWorkspace { .. })
            ));
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_symlink_out_of_the_workspace_is_refused() {
        // The case textual `..` stripping gets wrong. Every component of
        // `escape/passwd` is Normal, so only asking the filesystem where it
        // actually goes catches this.
        let (dir, root) = workspace();
        std::os::unix::fs::symlink("/etc", dir.path().join("escape")).unwrap();
        assert!(
            matches!(
                root.resolve("escape/passwd"),
                Err(CapabilityError::PathOutsideWorkspace { .. })
            ),
            "a symlinked directory must not become a way out"
        );
        assert!(matches!(
            root.resolve("escape"),
            Err(CapabilityError::PathOutsideWorkspace { .. })
        ));
    }

    #[test]
    #[cfg(unix)]
    fn a_symlink_inside_the_workspace_is_fine() {
        let (dir, root) = workspace();
        std::os::unix::fs::symlink(dir.path().join("src"), dir.path().join("alias")).unwrap();
        let resolved = root.resolve("alias/lib.rs").unwrap();
        assert!(resolved.starts_with(root.path()));
    }

    #[test]
    fn an_empty_path_names_nothing() {
        let (_dir, root) = workspace();
        assert!(matches!(
            root.resolve(""),
            Err(CapabilityError::InvalidArguments { .. })
        ));
    }

    #[test]
    fn a_file_is_not_a_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        assert!(matches!(
            WorkspaceRoot::open(&file),
            Err(CapabilityError::InvalidArguments { .. })
        ));
        assert!(matches!(
            WorkspaceRoot::open(dir.path().join("missing")),
            Err(CapabilityError::PathNotFound { .. })
        ));
    }

    // A patch's file is hashed at the next start through the file tools'
    // resolver and a handle, never through a link out of the folder, never
    // waiting on a FIFO, and never as absent when something that is no file
    // stands on the way.
    #[test]
    #[cfg(unix)]
    fn a_files_hash_is_read_through_handles() {
        let (dir, root) = workspace();
        assert_eq!(
            root.file_hash("src/lib.rs").unwrap(),
            Some(crate::capability::content_hash(b"fn main() {}\n"))
        );
        assert_eq!(root.file_hash("src/missing.rs").unwrap(), None);
        assert!(root.file_hash("src/lib.rs/x").is_err(), "through a file");
        assert!(root.file_hash("src").is_err(), "a directory");
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("out")).unwrap();
        assert!(matches!(
            root.file_hash("out"),
            Err(CapabilityError::PathOutsideWorkspace { .. })
        ));
        rustix::fs::mknodat(
            rustix::fs::CWD,
            dir.path().join("src/fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(root.file_hash("src/fifo").is_err());
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(20))
                .expect("the host never waits on a FIFO")
        );
    }
}
