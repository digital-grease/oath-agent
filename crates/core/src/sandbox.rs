//! The OS confinement a registered process runs inside.
//!
//! The design requires two enforcement planes: the capability broker for typed
//! operations, and an OS sandbox for arbitrary code. This module is the durable
//! record of the second one. It says what a sandbox was asked to enforce, so
//! "what confined this process" is answerable from the store rather than from a
//! backend's memory.
//!
//! Nothing here enforces anything. The backends live in `oath-execution`, which
//! is where puts them: `core` must not depend on a sandbox backend.

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::ids::{PluginInstanceId, SandboxId, TaskId, WorkspaceId};
use crate::time::Timestamp;

/// The mechanism that enforced a sandbox.
///
/// This as an open list with one member in this build. Another backend is a new
/// member, added with the code that enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum SandboxBackendKind {
    /// Linux namespaces through bubblewrap.
    Bubblewrap,
}

/// Where a sandbox is in its life. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxStatus {
    /// Confining a running process.
    Active,
    /// Its process has ended, and so has it.
    Ended,
}

/// What a mount exposes inside the sandbox. Closed.
///
/// Symbolic rather than a host path, so a spec names no private location: the
/// workspace is `Workspace` wherever it lives on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MountSource {
    /// The workspace view the process runs against.
    Workspace,
    /// The workspace's `.git`, which is always read-only.
    GitMetadata,
    /// The workspace's `.oath`, its project's policy files, which is always
    /// read-only.
    PolicyConfiguration,
    /// The managed Python runtime a kernel runs, always read-only at
    /// `/opt/oath/python`. Symbolic, like the workspace: where the runtime is
    /// on the host is not recorded.
    PythonRuntime,
    /// An extension's own files, always read-only: a local MCP server's
    /// install directory, an executable skill's package, or an active
    /// declarative skill's directory.
    ExtensionPackage,
    /// An executable skill's environment, always read-only.
    ExtensionEnvironment,
    /// A host system path, such as `/usr`. The only source with a host path.
    HostSystem,
    /// A private, empty, writable filesystem that ends with the sandbox.
    PrivateTmpfs,
    /// The sandbox's own `/proc`, for its own PID namespace.
    Proc,
    /// Minimal pseudo-devices.
    Dev,
}

/// Whether a mount may be written. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MountAccess {
    /// Readable, not writable.
    ReadOnly,
    /// Readable and writable.
    ReadWrite,
}

/// One mount in a sandbox's filesystem view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SandboxMount {
    /// The absolute path inside the sandbox.
    pub target: String,
    /// What is mounted there.
    pub source: MountSource,
    /// The host path, set only for [`MountSource::HostSystem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path: Option<String>,
    /// Whether it may be written.
    pub access: MountAccess,
}

/// A sandbox's network policy. Closed.
///
/// One member, because no `network.*` capability is enforced yet (invariant 8)
/// and raw network is off by default. A member arrives with the egress work
/// that enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetworkPolicy {
    /// No network at all: a fresh network namespace with nothing in it.
    Off,
}

/// Which syscall filter a sandbox asks for, by name. Closed.
///
/// One member, the one filter every sandbox asks for. Another arrives with the
/// program that defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SyscallFilterName {
    /// The filter describes: the host's own architecture only, and the calls a
    /// sandboxed process has no use for denied.
    Default,
}

/// A syscall filter, named with its version.
///
/// A name and a version, never the program: the program is the execution
/// crate's, built from them (`oath_execution::sandbox::syscall_filter`), so a
/// spec says which filter was asked for without carrying bytes a reader would
/// have to disassemble. A version is a change to what the filter denies; two
/// specs that name the same version ask for the same program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SyscallFilter {
    /// Which filter.
    pub name: SyscallFilterName,
    /// Which version of it.
    pub version: u32,
}

/// The resource limits a sandbox applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ResourceLimits {
    /// Processes and threads, counted inside the sandbox's user namespace.
    pub max_processes: u64,
    /// Open file descriptors per process.
    pub max_open_files: u64,
    /// The largest file a process may write.
    pub max_file_size_bytes: u64,
    /// The largest core dump. Zero disables them.
    pub core_dump_bytes: u64,
}

/// What a sandbox was asked to enforce.
///
/// Derived from grants and workspace by the supervisor, never from anything
/// the workspace or the model supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SandboxSpec {
    /// The filesystem view, in the order it is assembled.
    pub mounts: Vec<SandboxMount>,
    /// The network policy.
    pub network: NetworkPolicy,
    /// The resource limits.
    pub limits: ResourceLimits,
    /// The environment's variable names. Values are never recorded.
    pub environment: Vec<String>,
    /// The syscall filter the sandbox is asked to apply.
    ///
    /// A spec built in this build names `DEFAULT` at version 1, but no
    /// process is filtered yet. The filter's program is built and checked
    /// before every launch, and a spec naming no filter, or one this host
    /// cannot build, is refused; how the program then reaches bubblewrap
    /// waits on, and until it is built a process runs with no syscall filter
    /// whatever its spec names.
    ///
    /// Absent from a spec recorded, whose process ran with no filter. Left out
    /// of the serialization when absent, so such a spec reads back with none
    /// and its recorded digest is still the digest of the spec read back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall_filter: Option<SyscallFilter>,
}

impl SandboxSpec {
    /// The mount at `target`, if there is one.
    #[must_use]
    pub fn mount_at(&self, target: &str) -> Option<&SandboxMount> {
        self.mounts.iter().find(|m| m.target == target)
    }

    /// The canonical serialization a spec digest is computed over.
    ///
    /// Field order is the declaration order and every collection is a `Vec` in
    /// assembly order, so the same spec always serializes to the same bytes.
    ///
    /// # Panics
    ///
    /// Never: every field is a string, an integer or a unit enum, which
    /// `serde_json` always serializes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a sandbox spec always serializes")
    }
}

/// The OS confinement one registered process runs inside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Sandbox {
    /// Stable identity.
    pub id: SandboxId,
    /// The mechanism that enforced it.
    pub backend: SandboxBackendKind,
    /// The workspace view it exposes, for an agent's sandbox.
    pub workspace_id: Option<WorkspaceId>,
    /// The task it was prepared for, for an agent's sandbox.
    pub task_id: Option<TaskId>,
    /// The run of a runtime plugin it was prepared for, with no workspace
    /// and no task: present exactly when those two are absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_instance_id: Option<PluginInstanceId>,
    /// A digest of [`SandboxSpec::canonical_bytes`].
    pub spec_digest: ContentDigest,
    /// What it was asked to enforce.
    pub spec: SandboxSpec,
    /// Where it is in its life.
    pub status: SandboxStatus,
    /// When it was prepared.
    pub created_at: Timestamp,
    /// When it ended.
    pub ended_at: Option<Timestamp>,
}

impl Sandbox {
    /// Refuse a record whose owner is not exactly one of an agent's task and
    /// workspace or a plugin's run.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let agents = self.task_id.is_some() && self.workspace_id.is_some();
        let nobody = self.task_id.is_none() && self.workspace_id.is_none();
        let plugin = self.plugin_instance_id.is_some();
        if (agents && !plugin) || (nobody && plugin) {
            return Ok(());
        }
        Err(crate::error::DomainError::Malformed {
            field: "sandbox.owner",
            reason: "a sandbox is a task's against a workspace, or a plugin's run's",
        })
    }
}

/// Why the host refused to launch a process. Closed.
///
/// A refusal to launch fails closed and registers no process. It is not a
/// kill: a process the supervisor ended is recorded by its terminal status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxDenialReason {
    /// The backend is not installed or does not run.
    BackendUnavailable,
    /// The backend could not set up this sandbox.
    BackendFailed,
    /// A restriction the spec requires cannot be applied on this host.
    RestrictionUnavailable,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SandboxSpec {
        SandboxSpec {
            mounts: vec![SandboxMount {
                target: "/workspace".into(),
                source: MountSource::Workspace,
                host_path: None,
                access: MountAccess::ReadOnly,
            }],
            network: NetworkPolicy::Off,
            limits: ResourceLimits {
                max_processes: 1,
                max_open_files: 2,
                max_file_size_bytes: 3,
                core_dump_bytes: 0,
            },
            environment: vec!["PATH".into()],
            syscall_filter: Some(SyscallFilter {
                name: SyscallFilterName::Default,
                version: 1,
            }),
        }
    }

    #[test]
    fn the_same_spec_always_serializes_to_the_same_bytes() {
        // Two sandboxes with the same confinement have the same digest, which
        // needs the serialization to be a function of the spec.
        assert_eq!(spec().canonical_bytes(), spec().canonical_bytes());
        let mut other = spec();
        other.mounts[0].access = MountAccess::ReadWrite;
        assert_ne!(spec().canonical_bytes(), other.canonical_bytes());
    }

    #[test]
    fn the_spec_digest_covers_the_syscall_filter_its_name_and_its_version() {
        // Two specs asking for different filters are different confinements, so
        // they serialize differently.
        let named = spec().canonical_bytes();
        let mut later = spec();
        later.syscall_filter = Some(SyscallFilter {
            name: SyscallFilterName::Default,
            version: 2,
        });
        assert_ne!(named, later.canonical_bytes());
        let mut none = spec();
        none.syscall_filter = None;
        assert_ne!(named, none.canonical_bytes());
        let text = String::from_utf8(named).unwrap();
        assert!(
            text.ends_with(r#""syscall_filter":{"name":"DEFAULT","version":1}}"#),
            "{text}"
        );
    }

    #[test]
    fn a_spec_recorded_before_the_filter_was_named_reads_back_with_its_own_digest() {
        // A spec recorded has no `syscall_filter`. It reads back with none,
        // which is what its process ran with, and serializes to the bytes it
        // was recorded as, so the digest recorded beside it is still its spec's
        // digest.
        let recorded = concat!(
            r#"{"mounts":[{"target":"/workspace","source":"WORKSPACE","access":"READ_ONLY"}],"#,
            r#""network":"OFF","#,
            r#""limits":{"max_processes":1,"max_open_files":2,"max_file_size_bytes":3,"core_dump_bytes":0},"#,
            r#""environment":["PATH"]}"#
        );
        let read: SandboxSpec = serde_json::from_str(recorded).unwrap();
        assert_eq!(read.syscall_filter, None);
        assert_eq!(read.canonical_bytes(), recorded.as_bytes());
        let mut expected = spec();
        expected.syscall_filter = None;
        assert_eq!(read, expected);
    }

    #[test]
    fn a_spec_naming_a_filter_outside_the_vocabulary_does_not_decode() {
        // The name is closed. A row naming another filter is a corrupt row, not
        // a sandbox asking for something unknown.
        let mut value = serde_json::to_value(spec()).unwrap();
        value["syscall_filter"]["name"] = "PERMISSIVE".into();
        assert!(serde_json::from_value::<SandboxSpec>(value).is_err());
    }

    #[test]
    fn a_workspace_mount_names_no_host_path() {
        // A spec carries no private path.
        let text = String::from_utf8(spec().canonical_bytes()).unwrap();
        assert!(!text.contains("host_path"));
        assert!(text.contains("\"WORKSPACE\""));
    }
}
