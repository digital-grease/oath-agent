//! The OS sandbox: the second enforcement plane.
//!
//! The design requires two planes. The capability broker checks typed
//! operations; this module confines arbitrary code, which does not go through
//! the broker for anything it does once it is running. "Capability checks
//! authorize host operations; sandboxing constrains arbitrary code even when it
//! does not use the host SDK."
//!
//! # What is decided here and what is not
//!
//! The *spec* is decided here, and only from authority: [`derive_spec`] turns
//! the grants held and the host's system layout into a
//! [`SandboxSpec`]. Nothing the workspace contains, and nothing the model
//! produced, is an input. A project cannot mount itself writable or give itself
//! a network, because there is no parameter through which it could ask.
//!
//! *Enforcement* is a backend's ([`SandboxBackend`]). A backend either enforces
//! a spec or refuses to launch; there is no third answer, and in particular no
//! fallback to an unconfined process (invariant 7).
//!
//! One part of a spec is not yet enforced, and says so: its syscall filter.
//! The program is built before every launch, and a spec whose filter cannot
//! be built is refused, but how the program reaches bubblewrap waits on, so no
//! process runs under it yet ([`syscall_filter`]).

pub mod bubblewrap;
#[cfg(target_os = "linux")]
pub mod syscall_filter;

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use oath_core::capability::{Capability, ResourceScope};
use oath_core::process::CommandLine;
use oath_core::sandbox::{
    MountAccess, MountSource, NetworkPolicy, ResourceLimits, SandboxBackendKind,
    SandboxDenialReason, SandboxMount, SandboxSpec, SyscallFilter, SyscallFilterName,
};

pub use bubblewrap::BubblewrapBackend;

use crate::broker::{CapabilityBroker, CapabilityRequest};
use crate::capability::CapabilityContext;

/// Where the workspace appears inside a sandbox.
///
/// A fixed path rather than the host's, so nothing a process does depends on
/// where the workspace lives on the host. It does not hide that location: the
/// sandbox's `/proc` shows bubblewrap's arguments and the mount table, which
/// name the host path. "private paths" are about the environment, which carries
/// none.
pub const WORKSPACE_TARGET: &str = "/workspace";

/// The sandbox's private HOME.
pub const HOME_TARGET: &str = "/home/agent";

/// The environment every sandboxed process receives.
///
/// Constants of the backend, not values read from the host. A host `PATH`
/// naming a private directory, or a `HOME` naming the user's, never reaches a
/// sandbox, because nothing here reads either.
pub const ENVIRONMENT: &[(&str, &str)] = &[
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ("LANG", "C.UTF-8"),
    ("HOME", HOME_TARGET),
];

/// The resource limits every sandbox applies.
///
/// **Provisional.** What to bound and fixes no numbers. 256 processes is enough
/// for a parallel build and stops a fork bomb long before it troubles the host;
/// the count is per user namespace on the kernels this backend needs, so the
/// host user's own processes do not count against it. 1024 descriptors is the
/// common default. 1 GiB bounds a runaway writer without refusing an ordinary
/// build artifact. Core dumps are off, because a dump is a copy of process
/// memory written somewhere nobody asked for one.
pub const LIMITS: ResourceLimits = ResourceLimits {
    max_processes: 256,
    max_open_files: 1024,
    max_file_size_bytes: 1 << 30,
    core_dump_bytes: 0,
    // The cgroup's, recorded only once applied: a sandbox its cgroup and these
    // their values.
    memory_max_bytes: None,
    memory_swap_max_bytes: None,
    tasks_max: None,
    cpu_weight: None,
};

/// The syscall filter every spec names: `DEFAULT`, at version 1.
///
/// Named, and not yet applied: the program is built and checked before every
/// launch, by `syscall_filter::program_for_launch`, and how it reaches
/// bubblewrap waits on, so no process runs under it yet. A new version is a
/// change to what `syscall_filter::DenyClass::ALL` denies, made with the
/// version raised, so two specs naming the same version ask for the same
/// program.
pub const SYSCALL_FILTER: SyscallFilter = SyscallFilter {
    name: SyscallFilterName::Default,
    version: 1,
};

/// The directory inside a sandbox that `relative` names in the workspace.
#[must_use]
pub fn workspace_path(relative: &str) -> String {
    if relative.is_empty() {
        WORKSPACE_TARGET.to_owned()
    } else {
        format!("{WORKSPACE_TARGET}/{relative}")
    }
}

/// How much of the workspace a process may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceAccess {
    /// Not mounted at all.
    Hidden,
    /// Mounted read-only.
    ReadOnly,
    /// Mounted read-write, except `.git`.
    ReadWrite,
}

/// The filesystem capabilities a writable mount would exercise.
///
/// A writable directory cannot tell a write from a create, a delete or a
/// rename, so it is granted only when all four are held.
const MUTATING: &[&str] = &[
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

impl WorkspaceAccess {
    /// Derive the view from the standing authority `context` holds.
    ///
    /// Asks [`CapabilityBroker::holds`], which spends, mints and records
    /// nothing, so deriving a view is never mistaken for a request.
    #[must_use]
    pub fn derive(broker: &dyn CapabilityBroker, context: &CapabilityContext) -> Self {
        let holds = |name: &str| {
            let capability: Capability = name.parse().expect("a built-in capability name is valid");
            broker.holds(&CapabilityRequest {
                principal_id: context.principal_id,
                agent_id: context.agent_id,
                task_id: context.task_id,
                session_id: Some(context.session_id),
                workspace_id: Some(context.workspace_id),
                capability,
                resource_scope: ResourceScope::Workspace {
                    workspace_id: context.workspace_id,
                },
                operation: None,
            })
        };
        if !holds("filesystem.read") {
            return Self::Hidden;
        }
        if MUTATING.iter().all(|name| holds(name)) {
            Self::ReadWrite
        } else {
            Self::ReadOnly
        }
    }

    /// This access, for a workspace that is an `EPHEMERAL` view when
    /// `ephemeral`: a view that is never finalized or published is mounted
    /// read-write whenever it is mounted at all, so a verifier that holds no
    /// write capability can still build and test in it (as amended). What is
    /// hidden stays hidden: the rule changes how a visible workspace is mounted,
    /// never whether it is.
    #[must_use]
    pub const fn in_ephemeral_view(self, ephemeral: bool) -> Self {
        match self {
            Self::ReadOnly if ephemeral => Self::ReadWrite,
            other => other,
        }
    }
}

/// The host system files a sandbox shows, read-only.
///
/// Discovered from the host rather than assumed, because a merged-`/usr` host
/// has `/bin` as a link and an older one has it as a directory, and the view
/// must work on both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLayout {
    /// Paths bound read-only at the same place inside, in order.
    mounts: Vec<String>,
    /// Top-level links recreated inside, as `(path, target)`.
    ///
    /// Not part of the spec: a link into `/usr` exposes nothing `/usr` does
    /// not, and recording it would make the spec describe a host's packaging
    /// rather than a confinement.
    links: Vec<(String, String)>,
}

/// Top-level system directories, which are a link or a directory by host.
const SYSTEM_DIRECTORIES: &[&str] = &["/bin", "/sbin", "/lib", "/lib64", "/lib32"];

/// The files from `/etc` a sandbox shows.
///
/// **Provisional**, and deliberately short. The dynamic loader's cache and
/// configuration, so programs start; `alternatives`, which Debian-family hosts
/// route ordinary commands through; and the timezone. Nothing that names a
/// user, a host, a credential or a network: no `passwd`, no `hosts`, no
/// `resolv.conf`, no `ssl`. A tool that needs more is the evidence for adding
/// it, one file at a time.
const ETC_FILES: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/localtime",
];

impl SystemLayout {
    /// Read the host's layout.
    #[must_use]
    pub fn discover() -> Self {
        Self::discover_under(Path::new("/"))
    }

    /// Read the layout of a filesystem rooted at `root`, reporting paths as
    /// they would appear from inside it.
    #[must_use]
    pub fn discover_under(root: &Path) -> Self {
        let host = |path: &str| root.join(path.trim_start_matches('/'));
        let mut mounts = Vec::new();
        let mut links = Vec::new();
        if host("/usr").is_dir() {
            mounts.push("/usr".to_owned());
        }
        for dir in SYSTEM_DIRECTORIES {
            let Ok(metadata) = std::fs::symlink_metadata(host(dir)) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                if let Ok(target) = std::fs::read_link(host(dir)) {
                    links.push(((*dir).to_owned(), target.to_string_lossy().into_owned()));
                }
            } else if metadata.is_dir() {
                mounts.push((*dir).to_owned());
            }
        }
        for file in ETC_FILES {
            if host(file).exists() {
                mounts.push((*file).to_owned());
            }
        }
        Self { mounts, links }
    }

    /// The links to recreate, as `(path, target)`.
    #[must_use]
    pub fn links(&self) -> &[(String, String)] {
        &self.links
    }
}

/// `spec` with the managed Python runtime laid over it, read-only at
/// [`crate::python::provision::SANDBOX_RUNTIME`]: what a kernel's sandbox adds
/// to the one an `exec` gets.
#[must_use]
pub fn with_python_runtime(mut spec: SandboxSpec) -> SandboxSpec {
    spec.mounts.push(SandboxMount {
        target: crate::python::provision::SANDBOX_RUNTIME.to_owned(),
        source: MountSource::PythonRuntime,
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    spec
}

/// An extension's directory a launch shows its process, read-only: a local MCP
/// server's install directory, or an executable skill's package or environment.
/// Its source is one of the two extension members, and nothing else, since only
/// these constructors make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionMount {
    target: String,
    source: MountSource,
    host: PathBuf,
}

impl ExtensionMount {
    /// An extension's package or install directory, `host`, at `target`.
    #[must_use]
    pub fn package(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::ExtensionPackage,
            host: host.into(),
        }
    }

    /// An executable skill's environment, `host`, at `target`.
    #[must_use]
    pub fn environment(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::ExtensionEnvironment,
            host: host.into(),
        }
    }

    /// Where it appears inside the sandbox.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }
}

/// `spec` with `extensions` laid over it, each read-only, after everything
/// else so that each lies over what it covers. The spec names each by its
/// target and source only; where it is on the host is a binding.
#[must_use]
pub fn with_extensions(mut spec: SandboxSpec, extensions: &[ExtensionMount]) -> SandboxSpec {
    for mount in extensions {
        spec.mounts.push(SandboxMount {
            target: mount.target.clone(),
            source: mount.source,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
    }
    spec
}

/// The bindings `extensions` need, keyed by target.
#[must_use]
pub fn extension_bindings(
    extensions: &[ExtensionMount],
) -> std::collections::BTreeMap<String, PathBuf> {
    extensions
        .iter()
        .map(|m| (m.target.clone(), m.host.clone()))
        .collect()
}

/// Derive what a sandbox enforces.
///
/// The inputs are authority (`access`), whether the workspace has repository
/// metadata to protect, and the host's system layout. Nothing else: no argument
/// carries anything the workspace or the model supplied.
#[must_use]
pub fn derive_spec(
    access: WorkspaceAccess,
    git_metadata: bool,
    layout: &SystemLayout,
) -> SandboxSpec {
    let mut mounts: Vec<SandboxMount> = layout
        .mounts
        .iter()
        .map(|path| SandboxMount {
            target: path.clone(),
            source: MountSource::HostSystem,
            host_path: Some(path.clone()),
            access: MountAccess::ReadOnly,
        })
        .collect();
    let private = |target: &str, source: MountSource| SandboxMount {
        target: target.to_owned(),
        source,
        host_path: None,
        access: MountAccess::ReadWrite,
    };
    mounts.push(private("/proc", MountSource::Proc));
    mounts.push(private("/dev", MountSource::Dev));
    mounts.push(private("/tmp", MountSource::PrivateTmpfs));
    mounts.push(private(HOME_TARGET, MountSource::PrivateTmpfs));
    let workspace = match access {
        WorkspaceAccess::Hidden => None,
        WorkspaceAccess::ReadOnly => Some(MountAccess::ReadOnly),
        WorkspaceAccess::ReadWrite => Some(MountAccess::ReadWrite),
    };
    if let Some(workspace) = workspace {
        mounts.push(SandboxMount {
            target: WORKSPACE_TARGET.to_owned(),
            source: MountSource::Workspace,
            host_path: None,
            access: workspace,
        });
        // After the workspace, so it lies over it: read-only whatever the
        // workspace is ("always"). A writable workspace gets it even when no
        // `.git` exists yet, so a process cannot create one: the backend then
        // mounts an empty read-only filesystem there. A read-only workspace
        // without one needs nothing, since nothing in it can be created.
        if git_metadata || workspace == MountAccess::ReadWrite {
            mounts.push(SandboxMount {
                target: format!("{WORKSPACE_TARGET}/.git"),
                source: MountSource::GitMetadata,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
        // The project's policy files, the same way and for a stronger reason:
        // a policy file a process could write would be repository text
        // granting authority (invariant 10). Nothing reads one from a read-only
        // workspace that it could have changed.
        if workspace == MountAccess::ReadWrite {
            mounts.push(SandboxMount {
                target: format!("{WORKSPACE_TARGET}/.oath"),
                source: MountSource::PolicyConfiguration,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
    }
    SandboxSpec {
        secrets: Vec::new(),
        mounts,
        network: NetworkPolicy::Off,
        limits: LIMITS,
        environment: ENVIRONMENT
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
        syscall_filter: Some(SYSCALL_FILTER),
    }
}

/// Where the symbolic sources of a spec are on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBindings {
    /// The workspace root, for [`MountSource::Workspace`] and
    /// [`MountSource::GitMetadata`].
    pub workspace_root: PathBuf,
    /// The host's system layout.
    pub layout: SystemLayout,
    /// The provisioned Python runtime, for [`MountSource::PythonRuntime`].
    /// `None` for a process that runs no kernel.
    pub python_runtime: Option<PathBuf>,
    /// The host directories behind [`MountSource::ExtensionPackage`] and
    /// [`MountSource::ExtensionEnvironment`] mounts, keyed by the mount's
    /// target, so a spec names no host path. Empty for a process that mounts no
    /// extension.
    pub extensions: std::collections::BTreeMap<String, PathBuf>,
}

/// A signal a person or an agent may send a long-running process. Closed: these
/// four, and nothing that would stop a process without ending it, which the
/// supervisor could not then account for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessSignal {
    /// `SIGINT`: interrupt, as a terminal's Ctrl-C would.
    Interrupt,
    /// `SIGTERM`: ask it to end.
    Terminate,
    /// `SIGHUP`: often, reload.
    Hangup,
    /// `SIGKILL`: end it now.
    Kill,
}

/// Why a backend would not launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRefusal {
    /// The durable reason.
    pub reason: SandboxDenialReason,
    /// The backend's own account, for the host's log. Never recorded in the
    /// ledger, because it can name host paths.
    pub detail: String,
}

impl SandboxRefusal {
    pub(crate) fn new(reason: SandboxDenialReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

/// A spec a backend has checked it can enforce, ready to launch in.
#[derive(Debug, Clone)]
pub struct PreparedSandbox {
    spec: SandboxSpec,
    launcher: PathBuf,
    options: Vec<std::ffi::OsString>,
    wrapper: Vec<std::ffi::OsString>,
    #[cfg(target_os = "linux")]
    syscall_filter: syscall_filter::SyscallFilterProgram,
}

impl PreparedSandbox {
    /// What it enforces.
    #[must_use]
    pub const fn spec(&self) -> &SandboxSpec {
        &self.spec
    }

    /// The syscall filter's program its spec names, built for this host
    /// before the sandbox was prepared, and not yet given to the launcher:
    /// how it reaches bubblewrap is, so a process launched in this sandbox runs
    /// with no syscall filter yet ([`syscall_filter::program_for_launch`]).
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn syscall_filter(&self) -> &syscall_filter::SyscallFilterProgram {
        &self.syscall_filter
    }
}

/// An OS confinement mechanism.
///
/// A backend enforces a spec or refuses. It never runs a process less confined
/// than the spec says, because the only way to launch is through a
/// [`PreparedSandbox`], and only a backend that checked the spec makes one.
#[async_trait]
pub trait SandboxBackend: Send + Sync + std::fmt::Debug {
    /// Which mechanism this is.
    fn kind(&self) -> SandboxBackendKind;

    /// Whether this host can enforce a sandbox at all.
    ///
    /// # Errors
    ///
    /// Returns the refusal every launch would meet.
    async fn probe(&self) -> Result<(), SandboxRefusal>;

    /// Check that `spec` can be enforced here, before anything runs.
    ///
    /// # Errors
    ///
    /// Returns a refusal, which the supervisor records as `sandbox.denied`.
    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal>;

    /// Launch `command` inside `prepared`, in `cwd` inside the sandbox.
    ///
    /// The returned child is the backend's own process. Ending it ends the
    /// whole sandbox, every descendant included. Its standard output and error
    /// are piped; its standard input is piped when `stdin` is set, for a
    /// long-running process that is written to, and empty otherwise.
    ///
    /// # Errors
    ///
    /// Returns the launch failure.
    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<tokio::process::Child>;

    /// Deliver `signal` to the command a sandbox runs, whose launcher is the
    /// supervisor's child `launcher_pid`.
    ///
    /// The command, not the launcher: a sandbox's launcher may not pass a
    /// signal on, and the person asking to interrupt a server means the
    /// server. A command that has already exited is not an error.
    ///
    /// # Errors
    ///
    /// Returns the failure to deliver it.
    fn signal(&self, launcher_pid: u32, signal: ProcessSignal) -> std::io::Result<()>;

    /// End a sandbox the supervisor is stopping, and return only once nothing
    /// in it is still running.
    ///
    /// The default kills and reaps the backend's process, which is enough for
    /// a backend whose process is the whole sandbox. A backend whose sandbox
    /// outlives its process for a moment, as a PID namespace being torn down
    /// does, waits for that too: a supervisor that reports a stop must not be
    /// reporting it early.
    async fn stop(&self, child: &mut tokio::process::Child) {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }

    /// End a sandbox whose child is being dropped without a stop: the task
    /// supervising it was dropped, as when the async runtime it ran on stops
    /// with its host.
    ///
    /// Synchronous, since it runs in a drop, and it may not leave anything in
    /// the sandbox running: a sandbox never outlives the host that started
    /// it. It need not wait for the sandbox to be gone, only make sure it
    /// will be. The default kills the backend's process, which is enough for
    /// a backend whose process is the whole sandbox; the child's own drop
    /// kills it again and reaps it.
    fn abandon(&self, child: &mut tokio::process::Child) {
        let _ = child.start_kill();
    }
}

/// A sandbox's launched child, which ends its sandbox if it is dropped
/// unstopped.
///
/// The backend's child is spawned to be killed as it is dropped, but killing
/// the backend's own process is not always enough to end the sandbox: a
/// bubblewrap launcher killed while it is still building the sandbox leaves a
/// namespace whose init has not yet asked to die with it, and that init goes
/// on to run the command with nobody supervising it. A stop handles that
/// ([`SandboxBackend::stop`]); this does the same for a child that is dropped
/// instead, through [`SandboxBackend::abandon`], before the child's own drop
/// kills and reaps the launcher.
pub(crate) struct SandboxedChild {
    child: tokio::process::Child,
    backend: std::sync::Arc<dyn SandboxBackend>,
}

impl SandboxedChild {
    /// `child`, launched by `backend`.
    pub(crate) fn new(
        child: tokio::process::Child,
        backend: std::sync::Arc<dyn SandboxBackend>,
    ) -> Self {
        Self { child, backend }
    }
}

impl std::fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("launcher_pid", &self.child.id())
            .field("backend", &self.backend.kind())
            .finish()
    }
}

impl std::ops::Deref for SandboxedChild {
    type Target = tokio::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl std::ops::DerefMut for SandboxedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        // Exited and reaped, by a stop or on its own: nothing is left to end.
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        self.backend.abandon(&mut self.child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> SystemLayout {
        SystemLayout {
            mounts: vec!["/usr".into()],
            links: vec![("/bin".into(), "usr/bin".into())],
        }
    }

    #[test]
    fn a_hidden_workspace_is_not_mounted_at_all() {
        let spec = derive_spec(WorkspaceAccess::Hidden, true, &layout());
        assert!(spec.mount_at(WORKSPACE_TARGET).is_none());
        assert!(
            spec.mount_at("/workspace/.git").is_none(),
            "no metadata without the workspace it belongs to"
        );
    }

    #[test]
    fn a_writable_workspace_covers_git_metadata_even_when_there_is_none() {
        // "always". Without it, a process could create `.git` and plant a hook
        // that runs on the host at the next git command.
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &layout());
        assert_eq!(
            spec.mount_at("/workspace/.git").map(|m| m.access),
            Some(MountAccess::ReadOnly)
        );
        let read_only = derive_spec(WorkspaceAccess::ReadOnly, false, &layout());
        assert!(read_only.mount_at("/workspace/.git").is_none());
    }

    #[test]
    fn a_writable_workspace_covers_policy_configuration_read_only() {
        // The agent cannot write its own project's policy files, even where no
        // `.oath` exists yet.
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &layout());
        assert_eq!(
            spec.mount_at("/workspace/.oath")
                .map(|m| (m.source, m.access)),
            Some((MountSource::PolicyConfiguration, MountAccess::ReadOnly))
        );
        let workspace_at = spec
            .mounts
            .iter()
            .position(|m| m.target == WORKSPACE_TARGET);
        let oath_at = spec
            .mounts
            .iter()
            .position(|m| m.target == "/workspace/.oath");
        assert!(oath_at > workspace_at, "mounted after, so it lies over it");
        let read_only = derive_spec(WorkspaceAccess::ReadOnly, true, &layout());
        assert!(read_only.mount_at("/workspace/.oath").is_none());
    }

    #[test]
    fn git_metadata_is_read_only_over_a_writable_workspace() {
        let spec = derive_spec(WorkspaceAccess::ReadWrite, true, &layout());
        assert_eq!(
            spec.mount_at(WORKSPACE_TARGET).unwrap().access,
            MountAccess::ReadWrite
        );
        let git = spec.mount_at("/workspace/.git").unwrap();
        assert_eq!(git.access, MountAccess::ReadOnly);
        let workspace_at = spec
            .mounts
            .iter()
            .position(|m| m.target == WORKSPACE_TARGET);
        let git_at = spec
            .mounts
            .iter()
            .position(|m| m.target == "/workspace/.git");
        assert!(git_at > workspace_at, "mounted after, so it lies over it");
    }

    #[test]
    fn the_network_is_off_and_the_environment_names_three_variables() {
        // No parameter can change either.
        for access in [
            WorkspaceAccess::Hidden,
            WorkspaceAccess::ReadOnly,
            WorkspaceAccess::ReadWrite,
        ] {
            let spec = derive_spec(access, false, &layout());
            assert_eq!(spec.network, NetworkPolicy::Off);
            assert_eq!(spec.environment, ["PATH", "LANG", "HOME"]);
        }
    }

    #[test]
    fn the_environment_is_made_of_constants() {
        // Rebuilt, never passed through. The values are fixed text, so no host
        // value can be among them however the host was started.
        assert_eq!(
            ENVIRONMENT,
            &[
                ("PATH", "/usr/local/bin:/usr/bin:/bin"),
                ("LANG", "C.UTF-8"),
                ("HOME", "/home/agent"),
            ]
        );
    }

    #[test]
    fn only_host_system_mounts_carry_a_host_path() {
        // A spec names no private path.
        let spec = derive_spec(WorkspaceAccess::ReadWrite, true, &layout());
        for mount in &spec.mounts {
            assert_eq!(
                mount.host_path.is_some(),
                mount.source == MountSource::HostSystem,
                "{mount:?}"
            );
            if mount.source == MountSource::HostSystem {
                assert_eq!(mount.access, MountAccess::ReadOnly);
            }
        }
    }

    #[test]
    fn an_extension_mount_is_read_only_and_names_no_host_path() {
        // Whatever is asked, an extension's directory is read-only, and where
        // it is on the host is a binding, not the spec's.
        let mounts = [
            ExtensionMount::package("/srv/server", "/srv/server"),
            ExtensionMount::environment("/opt/oath/skill-env", "/data/env/abc"),
        ];
        let spec = with_extensions(
            derive_spec(WorkspaceAccess::ReadWrite, false, &layout()),
            &mounts,
        );
        let package = spec.mount_at("/srv/server").unwrap();
        assert_eq!(
            (package.source, package.access, package.host_path.as_deref()),
            (MountSource::ExtensionPackage, MountAccess::ReadOnly, None)
        );
        let environment = spec.mount_at("/opt/oath/skill-env").unwrap();
        assert_eq!(environment.source, MountSource::ExtensionEnvironment);
        assert_eq!(
            spec.mounts.last().unwrap().target,
            "/opt/oath/skill-env",
            "laid over the rest"
        );
        assert_eq!(
            extension_bindings(&mounts).get("/opt/oath/skill-env"),
            Some(&PathBuf::from("/data/env/abc"))
        );
        assert_eq!(spec.network, NetworkPolicy::Off);
    }

    #[test]
    fn a_layout_is_read_from_the_filesystem_it_describes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        std::fs::create_dir_all(root.path().join("lib64")).unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/ld.so.cache"), b"").unwrap();
        std::fs::write(root.path().join("etc/passwd"), b"root:x:0:0").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("usr/bin", root.path().join("bin")).unwrap();

        let layout = SystemLayout::discover_under(root.path());
        assert!(layout.mounts.contains(&"/usr".to_owned()));
        assert!(
            layout.mounts.contains(&"/lib64".to_owned()),
            "a real directory is bound"
        );
        assert!(layout.mounts.contains(&"/etc/ld.so.cache".to_owned()));
        assert!(
            !layout.mounts.iter().any(|m| m == "/etc/passwd"),
            "only the listed /etc files"
        );
        #[cfg(unix)]
        assert_eq!(
            layout.links,
            vec![("/bin".to_owned(), "usr/bin".to_owned())]
        );
    }
}
