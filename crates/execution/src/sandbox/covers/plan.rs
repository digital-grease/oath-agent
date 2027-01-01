//! Which of a sandbox's mounts are covers, read from what it is asked to enforce, so that whatever
//! launches one has them watched.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use oath_core::sandbox::{MountAccess, MountSource, SandboxMount, SandboxSpec};

use super::watch::{Cover, Plan, Shown, What};
use crate::sandbox::{HostBindings, MaskFiles};

/// One cover of a spec's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::sandbox) struct CoverOf<'a> {
    /// The mount that is the cover.
    pub mount: &'a SandboxMount,
    /// The folder of the host's it covers a path of.
    pub folder: &'a SandboxMount,
    /// Which path of it.
    pub relative: &'a str,
    /// What for.
    pub what: What,
}

/// Whether a mount shows a folder of the host's that may change while the sandbox runs.
const fn shows_a_folder(source: MountSource) -> bool {
    matches!(
        source,
        MountSource::Workspace
            | MountSource::Toolchain
            | MountSource::NamedFile
            | MountSource::ExtensionPackage
            | MountSource::ExtensionEnvironment
            | MountSource::KernelEnvironment
            | MountSource::ProgramStart
    )
}

/// The covers of `spec`, in the order they are laid: each mount over a path of a folder of the
/// host's laid before it.
pub(in crate::sandbox) fn covers_of(spec: &SandboxSpec) -> Vec<CoverOf<'_>> {
    let mut shown = 0;
    let mut out = Vec::new();
    for (at, mount) in spec.mounts.iter().enumerate() {
        let below = spec.mounts[..at]
            .iter()
            .filter(|folder| shows_a_folder(folder.source))
            .filter_map(|folder| {
                let relative = mount.target.strip_prefix(&folder.target)?;
                let relative = relative.strip_prefix('/')?;
                (!relative.is_empty()).then_some((folder, relative))
            })
            .max_by_key(|(folder, _)| folder.target.len());
        let Some((folder, relative)) = below else {
            continue;
        };
        let what = match mount.source {
            MountSource::GitMetadata
            | MountSource::PolicyConfiguration
            | MountSource::ProtectedPath => What::ReadOnly,
            MountSource::SecretPath => What::Secret,
            MountSource::SecretRedacted => What::Configuration,
            MountSource::ChannelMask => What::Channel,
            source if shows_a_folder(source) => {
                shown += 1;
                What::Shown(shown - 1)
            }
            _ => continue,
        };
        out.push(CoverOf {
            mount,
            folder,
            relative,
            what,
        });
    }
    out
}

/// Whether a mount shows a folder a launch hides secrets in: one may come there where there was
/// none, so it is watched with or without a cover.
const fn is_judged(source: MountSource) -> bool {
    matches!(source, MountSource::Workspace | MountSource::Toolchain)
}

/// `spec` with what its covers are made of shown to it, where it has any or may come to: last,
/// read-only, at [`super::TARGET`]. Once every other mount is laid.
#[must_use]
pub fn with_covers(mut spec: SandboxSpec) -> SandboxSpec {
    if spec.mounts.iter().any(|m| is_judged(m.source)) || !covers_of(&spec).is_empty() {
        spec.mounts.push(SandboxMount {
            target: super::TARGET.to_owned(),
            source: MountSource::Covers,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
    }
    spec
}

/// Whether `spec` shows what its covers are made of.
#[must_use]
pub fn shows_covers(spec: &SandboxSpec) -> bool {
    spec.mounts.iter().any(|m| m.source == MountSource::Covers)
}

/// Where on the host what `mount` shows is, for one that shows a folder of the host's or a file of
/// an extension's.
pub(in crate::sandbox) fn host_of<'a>(
    mount: &SandboxMount,
    workspace: &'a Path,
    toolchain: Option<&'a crate::sandbox::toolchain::ToolchainBinding>,
    extensions: &'a BTreeMap<String, PathBuf>,
) -> Option<&'a Path> {
    match mount.source {
        MountSource::Workspace => Some(workspace),
        MountSource::Toolchain | MountSource::NamedFile => {
            toolchain?.folders.get(&mount.target).map(PathBuf::as_path)
        }
        _ => extensions.get(&mount.target).map(PathBuf::as_path),
    }
}

impl Plan {
    /// What is watched of a sandbox `spec` describes, where it is shown a folder a secret may come
    /// in or has a cover: `masks` what they are made of. `None` too for a cover of a folder `bindings` binds nothing for, which the launch
    /// refuses by itself.
    ///
    /// # Errors
    ///
    /// Why a folder shown cannot be held open.
    pub(in crate::sandbox) fn of(
        spec: &SandboxSpec,
        bindings: &HostBindings,
        masks: &MaskFiles,
    ) -> std::io::Result<Option<Self>> {
        let mut plan = Self {
            shown: Vec::new(),
            covers: Vec::new(),
            held: masks.dir().to_owned(),
            step: super::step_of_this_host(),
            judge: masks.judge().clone(),
            shares: bindings.shared.as_ref().map(|s| s.tmp().to_owned()),
        };
        let covers = covers_of(spec);
        let folders = (spec.mounts.iter())
            .filter(|mount| is_judged(mount.source))
            .chain(covers.iter().map(|cover| cover.folder));
        for folder in folders {
            if plan.shown.iter().any(|shown| shown.target == folder.target) {
                continue;
            }
            let host = host_of(
                folder,
                &bindings.workspace_root,
                bindings.toolchain.as_ref(),
                &bindings.extensions,
            );
            let Some(host) = host else {
                return Ok(None);
            };
            let writable = folder.access == MountAccess::ReadWrite;
            plan.shown
                .push(Shown::open(host, folder.target.clone(), writable)?);
        }
        for cover in covers {
            let shown = plan
                .shown
                .iter()
                .position(|shown| shown.target == cover.folder.target);
            plan.covers.extend(shown.map(|shown| Cover {
                shown,
                relative: cover.relative.to_owned(),
                what: cover.what,
            }));
        }
        Ok((!plan.shown.is_empty()).then_some(plan))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{ExtensionMount, SystemLayout, WorkspaceAccess, derive_spec};

    fn layout() -> SystemLayout {
        SystemLayout {
            mounts: vec!["/usr".into()],
            links: Vec::new(),
            certificates: Vec::new(),
        }
    }

    // A writable folder always has two, there or not; a program shown over its place in the folder,
    // or in a folder of its own, is one, and a folder shown beside them is none. A sandbox shown no
    // folder has none, and is shown nothing for them; one shown a folder it only reads has none yet,
    // and what one would be laid from.
    #[test]
    fn what_lies_over_a_path_of_a_folder_shown_is_a_cover_and_nothing_else_is() {
        let hidden = derive_spec(WorkspaceAccess::Hidden, false, &layout());
        assert_eq!(with_covers(hidden.clone()), hidden);
        let read = derive_spec(WorkspaceAccess::ReadOnly, false, &layout());
        assert!(covers_of(&read).is_empty() && shows_covers(&with_covers(read)));
        let spec = crate::sandbox::with_extensions(
            derive_spec(WorkspaceAccess::ReadWrite, true, &layout()),
            &[
                ExtensionMount::package("/srv/server", "/srv/server"),
                ExtensionMount::package("/srv/server/bin/run", "/copies/0"),
                ExtensionMount::package("/workspace/tools/run.py", "/copies/1"),
            ],
        );
        let found: Vec<_> = covers_of(&spec)
            .into_iter()
            .map(|c| (c.folder.target.as_str(), c.relative, c.what))
            .collect();
        assert_eq!(
            found,
            [
                ("/workspace", ".git", What::ReadOnly),
                ("/workspace", ".oath", What::ReadOnly),
                ("/workspace", "tools/run.py", What::Shown(0)),
                ("/srv/server", "bin/run", What::Shown(1)),
            ]
        );
        let shown = with_covers(spec);
        assert!(shows_covers(&shown));
        assert_eq!(shown.mounts.last().unwrap().target, super::super::TARGET);
    }

    // A toolchain folder declared within another is shown over its place in it, and is a cover as
    // any other is: a launch shows it, and has it to lay again.
    #[test]
    fn a_toolchain_folder_within_another_is_shown_and_can_be_laid_again() {
        use crate::sandbox::bubblewrap::BubblewrapBackend;
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join("cargo/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let placed = crate::sandbox::toolchain::Placed {
            folders: vec![
                ("/home/agent/.cargo".to_owned(), home.path().join("cargo")),
                ("/home/agent/.cargo/bin".to_owned(), bin.clone()),
            ],
            ..Default::default()
        };
        let layout = SystemLayout::discover();
        let spec = crate::sandbox::with_toolchain(
            derive_spec(WorkspaceAccess::Hidden, false, &layout),
            &placed,
        );
        let none = BTreeMap::new();
        let (spec, masks) =
            crate::sandbox::with_covers(spec, None, Some(&placed), &none, None).unwrap();
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from("/nonexistent"),
            layout,
            python_runtime: None,
            extensions: none,
            reserved: Default::default(),
            egress: None,
            masks,
            landlock: None,
            toolchain: Some(placed.binding()),
            files: None,
        };
        let options = BubblewrapBackend::options(&spec, &bindings).unwrap();
        let place = format!("{}/shown-0", super::super::TARGET);
        assert!(
            options
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == *bin.as_os_str() && w[2] == *place),
            "{options:?}"
        );
        let masks = bindings.masks.as_ref().unwrap();
        let plan = Plan::of(&spec, &bindings, masks).unwrap().unwrap();
        assert_eq!(plan.covers.len(), 1);
        assert_eq!(plan.covers[0].what, What::Shown(0));
    }
}
