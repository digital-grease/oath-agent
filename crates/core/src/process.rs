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
use crate::sandbox::SyscallFilter;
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

/// Which of its sandbox's cgroup limits a process reached. Closed.
///
/// Read from the cgroup's `memory.events` and `pids.events` when the
/// process ends. A sandbox ended by its memory limit is recorded `FAILED`
/// with `MEMORY`, which removes ambiguity of 128 plus a signal for this one
/// cause and no other; a task limit hit is recorded `TASKS` whatever the
/// status, since a process may go on after a fork is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LimitReached {
    /// The cgroup's `memory.max`: the kernel ended the sandbox.
    Memory,
    /// The cgroup's `pids.max`: a fork or a thread was refused.
    Tasks,
}

/// What a credential binding for processes records as what it is for:
/// `process:<name>`, its own name, a form no integration's, deployment's or
/// plugin's name takes, so none of their bindings can reach a process and
/// this one reaches nothing of theirs.
#[must_use]
pub fn process_binding_target(binding: &str) -> String {
    format!("{PROCESS_BINDING_PREFIX}{binding}")
}

/// The prefix of [`process_binding_target`]'s form.
pub const PROCESS_BINDING_PREFIX: &str = "process:";

/// Whether a binding's recorded `provider_or_integration` is a process's.
#[must_use]
pub fn is_process_binding_target(recorded: &str) -> bool {
    recorded.starts_with(PROCESS_BINDING_PREFIX)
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
    /// Which cgroup limit it reached, once ended, if any.
    ///
    /// Absent for every process launched before a sandbox its cgroup, and for
    /// one that reached none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_reached: Option<LimitReached>,
    /// The syscall filter applied to it, by name and version, when one was
    /// (so that a record never overstates).
    ///
    /// Its sandbox's spec says what the sandbox was asked to apply; this
    /// says what its launch delivered. **Absent means none was applied**,
    /// which is true of every process launched so far: the filter's program
    /// is built and checked before each launch and passed to nothing, the
    /// trampoline, delivers it, and that unit fills this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_syscall_filter: Option<SyscallFilter>,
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
        if !((agents && !plugin) || (nobody && plugin)) {
            return Err(crate::error::DomainError::Malformed {
                field: "process.owner",
                reason: "a process is an agent's, on a task, against a workspace, or a plugin's run's",
            });
        }
        match self.limit_reached {
            Some(_) if !self.status.is_terminal() => Err(crate::error::DomainError::Malformed {
                field: "process.limit_reached",
                reason: "a limit is recorded on a process's ending",
            }),
            Some(LimitReached::Memory) if self.status != ProcessStatus::Failed => {
                Err(crate::error::DomainError::Malformed {
                    field: "process.limit_reached",
                    reason: "a process ended by its memory limit is FAILED",
                })
            }
            _ => Ok(()),
        }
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

    fn process() -> Process {
        Process {
            id: ProcessId::generate(),
            owner_agent_id: Some(AgentId::generate()),
            task_id: Some(TaskId::generate()),
            workspace_id: Some(WorkspaceId::generate()),
            plugin_instance_id: None,
            sandbox_id: SandboxId::generate(),
            operation_id: None,
            command: CommandLine {
                program: "true".into(),
                args: Vec::new(),
            },
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: Timestamp::UNIX_EPOCH,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
            limit_reached: None,
            applied_syscall_filter: None,
        }
    }

    #[test]
    fn a_limit_is_recorded_on_an_ending_and_memory_only_on_a_failure() {
        // A sandbox ended by its memory limit is `FAILED` with `MEMORY`;
        // `TASKS` is recorded on the ending whatever the status; and a running
        // process has reached nothing yet.
        let mut running = process();
        running.limit_reached = Some(LimitReached::Tasks);
        assert!(running.validate().is_err());

        let mut failed = process();
        failed.status = ProcessStatus::Failed;
        failed.limit_reached = Some(LimitReached::Memory);
        failed.validate().unwrap();

        let mut exited = process();
        exited.status = ProcessStatus::Exited;
        exited.exit_code = Some(137);
        exited.limit_reached = Some(LimitReached::Memory);
        assert!(exited.validate().is_err());
        exited.limit_reached = Some(LimitReached::Tasks);
        exited.validate().unwrap();
    }

    #[test]
    fn a_process_recorded_before_milestone_17_applied_no_filter_and_reached_no_limit() {
        // Absent means no filter was applied, which is what every process
        // launched before delivery ran with, and the two fields are left out
        // when absent.
        let text = serde_json::to_string(&process()).unwrap();
        assert!(!text.contains("applied_syscall_filter"), "{text}");
        assert!(!text.contains("limit_reached"), "{text}");
        let read: Process = serde_json::from_str(&text).unwrap();
        assert_eq!(read.applied_syscall_filter, None);
        assert_eq!(read.limit_reached, None);
    }

    #[test]
    fn a_process_binding_is_recorded_in_a_form_no_other_bindings_name_takes() {
        // `process:<name>`, beside `deployment:` and `plugin:`, and never an
        // integration's bare name.
        assert_eq!(process_binding_target("gh-token"), "process:gh-token");
        assert!(is_process_binding_target("process:gh-token"));
        for other in ["github", "deployment:sonnet", "plugin:otel"] {
            assert!(!is_process_binding_target(other));
        }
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
