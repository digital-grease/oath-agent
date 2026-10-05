//! The persistent Python kernel and its saved namespaces.
//!
//! Python is valuable but disposable. These records say which kernel ran for a
//! session, on which runtime, why it ended, and what each save of its namespace
//! held and left out. None of them is canonical state: losing a kernel costs a
//! restore, and a snapshot is a recovery optimization, never a source of truth.
//!
//! On 2026-10-03.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{
    AgentId, ArtifactId, KernelId, KernelSnapshotId, ProcessId, SessionId, WorkspaceId,
};
use crate::time::Timestamp;

/// Where a kernel is in its life. Closed.
///
/// A kernel is recorded once it has announced itself, so there is no starting
/// state: one that never announces is a failed start, recorded only as its
/// process ending, `CANCELLED` when the host stopped it for not announcing in
/// time and `EXITED` when it ended first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KernelStatus {
    /// Serving its session.
    Running,
    /// Ended, with a reason.
    Ended,
}

/// Why a kernel ended. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KernelEndReason {
    /// Its host or session stopped it.
    Shutdown,
    /// It was replaced: the workspace view its session's grants give changed.
    Restarted,
    /// An interrupt, a save or a restore was not answered in time.
    Unresponsive,
    /// Its process ended without being asked to, or the host ended it for
    /// breaking the protocol, which a save larger than asked for does.
    Crashed,
    /// A host started and found it recorded running by a predecessor.
    HostLost,
}

/// One run of a session's persistent Python environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PythonKernel {
    /// Stable identity.
    pub id: KernelId,
    /// The session whose working state it holds.
    pub session_id: SessionId,
    /// The agent whose authority its host calls are made with.
    pub agent_id: AgentId,
    /// The workspace it runs against.
    pub workspace_id: WorkspaceId,
    /// The `ATTACHED` process it runs.
    pub process_id: ProcessId,
    /// The digest naming the provisioned runtime.
    pub runtime_id: String,
    /// The CPython version it runs.
    pub runtime_version: String,
    /// The digest of the runtime's locked package list.
    pub package_fingerprint: String,
    /// The kernel protocol version it announced.
    pub protocol_version: String,
    /// The snapshot it was restored from, if any.
    pub restored_from_snapshot_id: Option<KernelSnapshotId>,
    /// Where it is in its life.
    pub status: KernelStatus,
    /// When it announced itself.
    pub started_at: Timestamp,
    /// When it ended. Set with `end_reason`, and only when ended.
    pub ended_at: Option<Timestamp>,
    /// Why it ended. Set with `ended_at`, and only when ended.
    pub end_reason: Option<KernelEndReason>,
}

impl PythonKernel {
    /// Check the shape: an ending and its reason are set together, and only on
    /// an ended kernel.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for a record that says otherwise, and
    /// [`DomainError::Empty`] for a missing runtime field.
    pub fn validate(&self) -> Result<(), DomainError> {
        let ended = self.status == KernelStatus::Ended;
        if ended != self.ended_at.is_some() || ended != self.end_reason.is_some() {
            return Err(DomainError::Malformed {
                field: "PythonKernel.end_reason",
                reason: "a kernel's end and its reason are set together, and only when it has ended",
            });
        }
        for (name, value) in [
            ("runtime_id", &self.runtime_id),
            ("runtime_version", &self.runtime_version),
            ("package_fingerprint", &self.package_fingerprint),
            ("protocol_version", &self.protocol_version),
        ] {
            if value.is_empty() {
                return Err(DomainError::Empty { field: name });
            }
        }
        Ok(())
    }
}

/// Why a variable was not saved, or not restored. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SkipReason {
    /// A type the snapshot does not keep, such as a socket or a generator.
    NotDurable,
    /// Larger than a snapshot may hold.
    TooLarge,
    /// A kept type whose value could not be written, such as a cycle.
    Unserializable,
    /// A handle the host did not validate when it was restored. A restore's
    /// reason, never a save's.
    HandleInvalid,
}

/// A variable a save or a restore left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SkippedVariable {
    /// Its name in the namespace.
    pub name: String,
    /// Its Python type's name, for the person reading the report.
    pub type_name: String,
    /// Why.
    pub reason: SkipReason,
}

/// A saved durable namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelSnapshot {
    /// Stable identity.
    pub id: KernelSnapshotId,
    /// The kernel that saved it.
    pub kernel_id: KernelId,
    /// The kernel's session, by which the latest save is found.
    pub session_id: SessionId,
    /// The saved namespace: an `oath.kernel.snapshot/1` JSON document.
    pub artifact_id: ArtifactId,
    /// The names the artifact holds.
    pub variables: Vec<String>,
    /// The names it does not, with why.
    pub skipped: Vec<SkippedVariable>,
    /// The CPython version that saved it.
    pub runtime_version: String,
    /// The package fingerprint of the runtime that saved it.
    pub package_fingerprint: String,
    /// When it was saved.
    pub created_at: Timestamp,
}

impl KernelSnapshot {
    /// Check that a save names no restore's reason.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for a variable both saved and
    /// skipped, or skipped as `HANDLE_INVALID`.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::HandleInvalid)
        {
            return Err(DomainError::Malformed {
                field: "KernelSnapshot.skipped",
                reason: "a save does not skip a value as HANDLE_INVALID; that is a restore's reason",
            });
        }
        if self
            .skipped
            .iter()
            .any(|s| self.variables.contains(&s.name))
        {
            return Err(DomainError::Malformed {
                field: "KernelSnapshot.skipped",
                reason: "a variable is either saved or skipped",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel() -> PythonKernel {
        PythonKernel {
            id: KernelId::generate(),
            session_id: SessionId::generate(),
            agent_id: AgentId::generate(),
            workspace_id: WorkspaceId::generate(),
            process_id: ProcessId::generate(),
            runtime_id: "blake3:00".into(),
            runtime_version: "3.13.7".into(),
            package_fingerprint: "blake3:11".into(),
            protocol_version: "1.0".into(),
            restored_from_snapshot_id: None,
            status: KernelStatus::Running,
            started_at: Timestamp::UNIX_EPOCH,
            ended_at: None,
            end_reason: None,
        }
    }

    #[test]
    fn a_kernels_end_and_its_reason_come_together_and_only_when_ended() {
        assert!(kernel().validate().is_ok());
        let mut ended = kernel();
        ended.status = KernelStatus::Ended;
        assert!(ended.validate().is_err(), "ended with no reason");
        ended.ended_at = Some(Timestamp::UNIX_EPOCH);
        ended.end_reason = Some(KernelEndReason::Crashed);
        assert!(ended.validate().is_ok());
        let mut running = kernel();
        running.end_reason = Some(KernelEndReason::Shutdown);
        assert!(running.validate().is_err(), "a running kernel has no end");
        let mut nameless = kernel();
        nameless.runtime_id.clear();
        assert!(nameless.validate().is_err());
    }

    #[test]
    fn a_save_never_skips_as_a_restore_does_nor_both_keeps_and_skips() {
        // HANDLE_INVALID is a restore's reason.
        let mut snapshot = KernelSnapshot {
            id: KernelSnapshotId::generate(),
            kernel_id: KernelId::generate(),
            session_id: SessionId::generate(),
            artifact_id: ArtifactId::generate(),
            variables: vec!["x".into()],
            skipped: vec![SkippedVariable {
                name: "sock".into(),
                type_name: "socket".into(),
                reason: SkipReason::NotDurable,
            }],
            runtime_version: "3.13.7".into(),
            package_fingerprint: "blake3:11".into(),
            created_at: Timestamp::UNIX_EPOCH,
        };
        assert!(snapshot.validate().is_ok());
        snapshot.skipped[0].reason = SkipReason::HandleInvalid;
        assert!(snapshot.validate().is_err());
        snapshot.skipped[0].reason = SkipReason::TooLarge;
        snapshot.skipped[0].name = "x".into();
        assert!(snapshot.validate().is_err());
    }
}
