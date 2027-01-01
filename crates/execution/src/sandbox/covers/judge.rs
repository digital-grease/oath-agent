//! What a launch would hide now: the launch's own walk and rules, asked of one path while the
//! sandbox runs, so that a file is judged the same whenever it comes.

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
    /// Its person's toolchain folders'.
    toolchain: Option<Arc<SecretRules>>,
}

impl Judge {
    /// The rules `launch` walked its workspace by, and `placed` its toolchain folders.
    #[must_use]
    pub fn of(launch: Option<&ProtectedLaunch>, placed: Option<&Placed>) -> Self {
        Self {
            workspace: launch.cloned().map(Arc::new),
            toolchain: placed.map(|placed| Arc::clone(&placed.rules)),
        }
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
        self.toolchain
            .as_ref()
            .map(|rules| crate::sandbox::toolchain::masked_now(&root, rules, below, deep))
            .transpose()
    }

    /// Whether something named `name` may be one a launch would mask, wherever it lies: what is
    /// worth asking of.
    pub(super) fn may_be(&self, shown: &Shown, name: &str) -> bool {
        let rules = if shown.target == WORKSPACE_TARGET {
            self.workspace.as_ref().map(|launch| launch.secrets())
        } else {
            self.toolchain.as_ref()
        };
        // A repository's settings, and cargo's, are judged by what they hold.
        rules.is_some_and(|rules| matches!(name, "config" | "config.toml") || rules.may_name(name))
    }
}
