//! Host-supervised processes.
//!
//! Long-running processes belong to the execution runtime's process supervisor,
//! not solely to a Python `subprocess` object.
//!
//! And daemon topology: **a stored PID is not a durable process identity.**
//! [`ProcessLifecycleClass`] therefore has exactly two members, and there is
//! deliberately no way to construct a `SupervisedDurable` process from a PID
//! alone.

use serde::{Deserialize, Serialize};

use crate::ids::{
    AgentId, ArtifactId, OperationId, PluginInstanceId, ProcessId, SandboxId, TaskId, WorkspaceId,
};
use crate::time::Timestamp;

/// How durable a registered host process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessLifecycleClass {
    /// Survives context compaction, frontend disconnect, and Python-kernel
    /// restart, but is **not** promised to survive loss of the authoritative
    /// supervisor.
    Attached,
    /// Launched through a durable supervisor backend that can prove process
    /// identity across a daemon or worker restart.
    SupervisedDurable,
}

impl ProcessLifecycleClass {
    /// Whether this class may be reattached after the supervisor restarts.
    ///
    /// Only [`ProcessLifecycleClass::SupervisedDurable`] may, and only via a
    /// backend that can establish identity — never from a persisted PID.
    #[must_use]
    pub const fn may_reattach_across_supervisor_restart(self) -> bool {
        matches!(self, Self::SupervisedDurable)
    }
}

/// How a durable supervisor proves a process is the one it thinks it is.
///
/// Deliberately not a PID: PIDs are recycled, so a PID match is not identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SupervisorIdentity {
    /// Which supervisor backend owns the process.
    pub backend: String,
    /// The backend's own durable handle for it.
    pub handle: String,
}

/// Which supervisor owns a process.
///
/// PROVISIONAL. The field; the topologies as a conceptual list ("may be"), so this is
/// an open list read from open language, not a closed vocabulary. The three below are
/// that list and nothing more, and a fourth arriving is a change to this enum rather
/// than to a decision. The supervisor offers [`SupervisorBackend::DaemonService`]:
/// one supervisor serves the host runtime the daemon owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum SupervisorBackend {
    /// A global service inside the `<daemon>`.
    DaemonService,
    /// A service the session worker is delegated.
    WorkerDelegated,
    /// A separate execution service.
    ExecutionService,
}

/// Lifecycle of a supervised process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessStatus {
    /// Being launched.
    Starting,
    /// Running.
    Running,
    /// Alive but idle.
    Waiting,
    /// Exited on its own, with an exit code.
    Exited,
    /// Ended by a signal the supervisor did not send, or could not be waited
    /// for.
    Failed,
    /// Ended by the supervisor: a timeout or a cancellation. A kill is this
    /// status, not an event of its own.
    Cancelled,
    /// The supervisor can no longer confirm its state.
    Lost,
}

impl ProcessStatus {
    /// Whether the process has finished and will not change again.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Exited | Self::Failed | Self::Cancelled | Self::Lost
        )
    }
}

/// A command as an executable plus an argument vector.
///
/// The design requires argv-based launch rather than an implicit shell command
/// string. Shell interpretation is a separate execution path with its own
/// capability, and is not reachable from this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CommandLine {
    /// The executable.
    pub program: String,
    /// Arguments, already split. Never re-parsed by a shell.
    pub args: Vec<String>,
}

/// A host-supervised execution object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Process {
    /// Stable identity.
    pub id: ProcessId,
    /// The agent that owns it: present, with its task and its workspace,
    /// exactly when no plugin owns it.
    pub owner_agent_id: Option<AgentId>,
    /// The task it belongs to, for an agent's process.
    pub task_id: Option<TaskId>,
    /// The workspace it runs against, for an agent's process.
    pub workspace_id: Option<WorkspaceId>,
    /// The run of a runtime plugin that owns it, with no task and no
    /// workspace: present exactly when no agent owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_instance_id: Option<PluginInstanceId>,
    /// The sandbox confining it.
    ///
    /// Required. A registered `Process` is run for an agent, on a task,
    /// against a workspace, or for a plugin's run, inside a sandbox. The
    /// permissive case is not a `Process` with fields unset: a raw descendant
    /// is an unregistered `EPHEMERAL_DESCENDANT` child with no handle.
    pub sandbox_id: SandboxId,
    /// The operation that ran it.
    ///
    /// Always set for an `exec`. Optional because a process something other
    /// than an operation launches, such as a persistent kernel, has none.
    pub operation_id: Option<OperationId>,
    /// What was run.
    pub command: CommandLine,
    /// How durable it is.
    pub lifecycle_class: ProcessLifecycleClass,
    /// Which supervisor owns it.
    pub supervisor_backend: Option<SupervisorBackend>,
    /// How the supervisor identifies it, for durable processes.
    pub supervisor_identity: Option<SupervisorIdentity>,
    /// Lifecycle state.
    pub status: ProcessStatus,
    /// When it started.
    pub started_at: Timestamp,
    /// When it ended.
    pub ended_at: Option<Timestamp>,
    /// Captured stdout, as an artifact rather than inline.
    pub stdout_artifact_id: Option<ArtifactId>,
    /// Captured stderr, as an artifact rather than inline.
    pub stderr_artifact_id: Option<ArtifactId>,
    /// Exit code, once known.
    pub exit_code: Option<i32>,
}

impl Process {
    /// Refuse a record whose owner is not exactly one of an agent, with its
    /// task and its workspace, or a plugin's run.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let agents =
            self.owner_agent_id.is_some() && self.task_id.is_some() && self.workspace_id.is_some();
        let nobody =
            self.owner_agent_id.is_none() && self.task_id.is_none() && self.workspace_id.is_none();
        let plugin = self.plugin_instance_id.is_some();
        if (agents && !plugin) || (nobody && plugin) {
            return Ok(());
        }
        Err(crate::error::DomainError::Malformed {
            field: "process.owner",
            reason: "a process is an agent's, on a task, against a workspace, or a plugin's run's",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_durable_processes_may_reattach() {
        assert!(!ProcessLifecycleClass::Attached.may_reattach_across_supervisor_restart());
        assert!(ProcessLifecycleClass::SupervisedDurable.may_reattach_across_supervisor_restart());
    }

    #[test]
    fn a_command_is_argv_not_a_shell_string() {
        let cmd = CommandLine {
            program: "cargo".into(),
            args: vec!["test".into(), "-p".into(), "oath-core".into()],
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("\"args\""));
        // There is no field a shell string could be smuggled through.
        assert!(!json.contains("shell"));
    }
}
