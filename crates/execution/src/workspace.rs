//! Resolving a workspace-relative path to a real one.
//!
//! # What this is not
//!
//! It is not workspace isolation, and it is not a sandbox. Four workspace modes,
//! the overlay and snapshot backends, and
//! [`oath_core::workspace::WorkspaceChangeSet`] publishing all arrive; the OS
//! enforcement plane arrives (two planes and this is neither).
//!
//! The design operates one [`oath_core::workspace::WorkspaceMode::LiveRw`] view
//! over a directory the user named, and this type is the containment rule for
//! it: a path that resolves outside the root does not resolve at all.
//!
//! # Why containment is checked after canonicalization
//!
//! Textual `..` stripping is not containment. A symlink inside the workspace
//! pointing at `/etc` is a path that looks contained and is not, and the only
//! way to tell is to ask the filesystem what the path actually names. So the
//! root is canonicalized once at construction, every resolution canonicalizes
//! what exists of the target, and the answer is a prefix comparison on real
//! paths rather than on the strings a caller supplied.

use std::path::{Component, Path, PathBuf};

use crate::error::{CapabilityError, CapabilityResult};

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
    /// The target need not exist. Every component that *does* exist is inspected
    /// with [`std::fs::symlink_metadata`], and a symlink is followed only when it
    /// lands back inside the root.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::PathOutsideWorkspace`] for an absolute path, a
    /// path containing a root or prefix component, a path that resolves outside
    /// the root by any route including a symlink, and a **dangling** symlink —
    /// whose target cannot be checked at all, so following it would be writing
    /// somewhere nobody has verified.
    pub fn resolve(&self, relative: &str) -> CapabilityResult<PathBuf> {
        let outside = || CapabilityError::PathOutsideWorkspace {
            path: relative.to_owned(),
        };
        if relative.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "an empty path names nothing".to_owned(),
            });
        }

        // Walk down from the root one component at a time. The earlier version
        // canonicalized the deepest *existing* ancestor and appended the rest,
        // which let a dangling symlink through: `canonicalize` fails on one, so
        // it was treated as a not-yet-created leaf and `fs::write` then followed
        // it out of the workspace. Checking each component as it is reached is
        // what closes that, and it is also the only way to notice a symlink that
        // appears part-way down a path whose ancestors are ordinary directories.
        let mut resolved = self.root.clone();
        for component in Path::new(relative).components() {
            let name = match component {
                Component::CurDir => continue,
                Component::Normal(name) => name,
                // Never workspace-relative, whatever they resolve to.
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(outside());
                }
            };
            resolved.push(name);

            let Ok(metadata) = std::fs::symlink_metadata(&resolved) else {
                // Does not exist yet. Nothing to follow, and the components
                // above were checked as they were reached.
                continue;
            };
            if metadata.file_type().is_symlink() {
                // A symlink is honoured only if its target is inside the root.
                // `canonicalize` fails for a dangling one, which is refused
                // rather than trusted.
                let target = resolved.canonicalize().map_err(|_| outside())?;
                if !target.starts_with(&self.root) {
                    return Err(outside());
                }
                resolved = target;
            }
        }

        if !resolved.starts_with(&self.root) {
            return Err(outside());
        }
        Ok(resolved)
    }

    /// Whether `relative` names anything inside Git's own metadata.
    ///
    /// "Arbitrary write access to source files MUST NOT automatically imply
    /// unrestricted `.git` mutation. Git metadata, hooks, config, and similar
    /// paths SHOULD be separately controlled or protected."
    ///
    /// The design has no second capability to control it *with* — the
    /// `workspace.*` capabilities that would express "may mutate repository
    /// metadata" arrive with the workspace abstraction deriving a `git.*`
    /// namespace from a tool name. So this build takes the other half: `.git`
    /// is *protected*, and mutation through the filesystem capability is
    /// refused outright.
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
    #[must_use]
    pub fn is_git_metadata(relative: &str) -> bool {
        Path::new(relative)
            .components()
            .any(|component| matches!(component, Component::Normal(name) if name == ".git"))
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
}
