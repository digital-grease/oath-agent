//! What a launch would hide now: the launch's own walk and rules, asked of one path while the
//! sandbox runs, so that a file is judged the same whenever it comes.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::watch::Shown;
use crate::protected::{Mask, ProtectedLaunch};
use crate::sandbox::WORKSPACE_TARGET;
use crate::sandbox::toolchain::Placed;
use crate::secret_paths::SecretRules;

/// The rules one sandbox was launched by.
#[derive(Debug, Clone, Default)]
pub struct Judge {
    /// Its workspace's.
    workspace: Option<Arc<ProtectedLaunch>>,
    /// Its person's toolchain folders', each by its place in the sandbox, as they hold within it.
    toolchain: BTreeMap<String, Arc<SecretRules>>,
    /// The same as they are, for any other folder that is shown, an extension's among them: none is judged by
    /// nothing.
    elsewhere: Option<Arc<SecretRules>>,
}

impl Judge {
    /// The rules `launch` walked its workspace by, and `placed` its toolchain folders.
    #[must_use]
    pub fn of(launch: Option<&ProtectedLaunch>, placed: Option<&Placed>) -> Self {
        Self {
            workspace: launch.cloned().map(Arc::new),
            toolchain: (placed.into_iter())
                .flat_map(|placed| {
                    (placed.folders.iter())
                        .map(|(target, host)| (target.clone(), Arc::new(placed.rules.within(host))))
                })
                .collect(),
            elsewhere: placed.map(|placed| Arc::clone(&placed.rules)),
        }
    }

    /// The rules of the toolchain folder at `target`.
    fn of_toolchain(&self, target: &str) -> Option<&Arc<SecretRules>> {
        self.toolchain.get(target).or(self.elsewhere.as_ref())
    }

    /// What a launch would mask of `shown` as it is now, at `below`, and at a folder it lies in.
    /// `None` for a folder it has no rules for.
    pub(super) fn masks(&self, shown: &Shown, below: &str) -> Result<Option<Vec<Mask>>, String> {
        self.masks_at(shown, below, false)
    }

    /// The same, and, where `deep`, within `below` too.
    pub(super) fn masks_at(
        &self,
        shown: &Shown,
        below: &str,
        deep: bool,
    ) -> Result<Option<Vec<Mask>>, String> {
        let root = shown.path();
        if shown.target == WORKSPACE_TARGET {
            return self
                .workspace
                .as_ref()
                .map(|launch| launch.masked_now(&root, below, deep))
                .transpose()
                .map_err(|refused| refused.to_string());
        }
        self.of_toolchain(&shown.target)
            .map(|rules| crate::sandbox::toolchain::masked_now(&root, rules, below, deep))
            .transpose()
    }

    /// Whether something named `name` may be one a launch would mask, wherever it lies: what is
    /// worth asking of.
    pub(super) fn may_be(&self, shown: &Shown, name: &str) -> bool {
        let rules = if shown.target == WORKSPACE_TARGET {
            self.workspace.as_ref().map(|launch| launch.secrets())
        } else {
            self.of_toolchain(&shown.target)
        };
        // A repository's settings, and cargo's, are judged by what they hold.
        rules.is_some_and(|rules| matches!(name, "config" | "config.toml") || rules.may_name(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every folder that is shown is judged as its secrets come: a toolchain's by the whole way to it, and one that
    // is none of those, an extension's, by the rules as they are.
    #[test]
    fn no_folder_that_is_shown_is_judged_by_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let docker = dir.path().join(".docker");
        let package = dir.path().join("package");
        for folder in [&docker, &package] {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("config.json"), "{}").unwrap();
            std::fs::write(folder.join(".env"), "KEY=x").unwrap();
        }
        let placed = Placed {
            folders: vec![("/home/agent/.docker".to_owned(), docker.clone())],
            ..Placed::default()
        };
        let judge = Judge::of(None, Some(&placed));
        let is_masked = |folder: &std::path::Path, target: &str, below: &str| {
            let shown = Shown::open(folder, target.to_owned(), false).unwrap();
            let masks = judge.masks(&shown, below).unwrap().expect("it has rules");
            !masks.is_empty()
        };
        assert!(is_masked(&docker, "/home/agent/.docker", "config.json"));
        assert!(is_masked(&docker, "/home/agent/.docker", ".env"));
        assert!(is_masked(&package, "/extension", ".env"));
        assert!(!is_masked(&package, "/extension", "config.json"));
    }
}
