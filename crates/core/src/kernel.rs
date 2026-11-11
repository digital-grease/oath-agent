//! The persistent Python kernel and its saved namespaces.
//!
//! Python is valuable but disposable. These records say which kernel ran for a
//! session, on which runtime, why it ended, and what each save of its namespace
//! held and left out. None of them is canonical state: losing a kernel costs a
//! restore, and a snapshot is a recovery optimization, never a source of truth.
//!
//! On 2026-10-03. The design adds a restart a person asks for, the handles of
//! its SDK modules and what an execution displays.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{
    AgentId, ArtifactId, ChangeSetId, KernelId, KernelSnapshotId, MemoryId, ProcessId, SessionId,
    TaskId, WorkspaceId,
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
    /// It was replaced: the workspace view its session's grants give changed,
    /// or its folder's packages did
    /// (item 7).
    Restarted,
    /// An interrupt, a save or a restore was not answered in time.
    Unresponsive,
    /// Its process ended without being asked to, or the host ended it for
    /// breaking the protocol, which a save larger than asked for does.
    Crashed,
    /// A host started and found it recorded running by a predecessor.
    HostLost,
    /// A person asked for it to be restarted. `kernel.ended` names who asked.
    Requested,
    /// It was idle for the host's idle bound, saved and ended; its session's
    /// next execution restores it. Written from the milestone's.
    Idle,
    /// The host's bound on live kernels was reached, and it was the least
    /// recently used one that could be ended, saved and ended for another
    /// session's execution. Written from the milestone's.
    Evicted,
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

/// A session's saved namespace set aside by a person's clean restart: the next
/// kernel restores nothing saved at or before the save it names. Nothing is
/// deleted; the saves stay as the session's artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelNamespaceDiscard {
    /// The session whose namespace is set aside.
    pub session_id: SessionId,
    /// The latest save at the discard: the session's own or, for a fork that
    /// has made none, the one it started from.
    pub snapshot_id: KernelSnapshotId,
    /// Who asked.
    pub discarded_by: crate::ids::PrincipalId,
    /// When.
    pub discarded_at: Timestamp,
}

/// What a host handle in a saved namespace names, a closed list.
///
/// A handle holds an identity and never the data behind it. The kinds are
/// the ones the host validates at a restore; a handle of any other kind, or
/// one whose identity does not parse as its kind's, is dropped
/// `HANDLE_INVALID`. The snapshot document stays `oath.kernel.snapshot/1`: it
/// reads kinds as an open set, so a save made before a kind existed reads as
/// before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum HandleKind {
    /// An `ArtifactRef`: an artifact the session's history references.
    Artifact,
    /// A `ProcessHandle`: a process the kernel's agent started.
    Process,
    /// A `MemoryRef`: a memory eligible in the session's scope.
    Memory,
    /// An `AgentHandle`: a child of the kernel's agent in the session.
    Agent,
    /// A `TaskRef`: the kernel's agent's task, or one of its children's.
    Task,
    /// A `ChangeSetRef`: a change set one of those children made.
    Changeset,
}

impl HandleKind {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Artifact,
        Self::Process,
        Self::Memory,
        Self::Agent,
        Self::Task,
        Self::Changeset,
    ];

    /// The kind as a saved document and the kernel protocol spell it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Artifact => "artifact",
            Self::Process => "process",
            Self::Memory => "memory",
            Self::Agent => "agent",
            Self::Task => "task",
            Self::Changeset => "changeset",
        }
    }

    /// The kind `name` spells, or `None` for one this build does not know.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// A host handle as a saved namespace records it: its kind and its typed
/// identity, and nothing else.
///
/// The shape a restore validates. Whether the host gives a handle back is
/// the host's decision, made against the session's records at the restore:
/// parsing one says only that it is a handle of a kind the host knows,
/// naming an identity of that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostHandle {
    /// An artifact.
    Artifact(ArtifactId),
    /// A process.
    Process(ProcessId),
    /// A memory.
    Memory(MemoryId),
    /// A child agent.
    Agent(AgentId),
    /// A task.
    Task(TaskId),
    /// A change set.
    ChangeSet(ChangeSetId),
}

impl HostHandle {
    /// The handle a saved document's `{"kind", "id"}` names, or `None` for a
    /// kind this build does not know or an identity that is not of its kind.
    /// Fails closed: what does not parse is dropped `HANDLE_INVALID`.
    #[must_use]
    pub fn parse(kind: &str, id: &str) -> Option<Self> {
        Some(match HandleKind::parse(kind)? {
            HandleKind::Artifact => Self::Artifact(id.parse().ok()?),
            HandleKind::Process => Self::Process(id.parse().ok()?),
            HandleKind::Memory => Self::Memory(id.parse().ok()?),
            HandleKind::Agent => Self::Agent(id.parse().ok()?),
            HandleKind::Task => Self::Task(id.parse().ok()?),
            HandleKind::Changeset => Self::ChangeSet(id.parse().ok()?),
        })
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> HandleKind {
        match self {
            Self::Artifact(_) => HandleKind::Artifact,
            Self::Process(_) => HandleKind::Process,
            Self::Memory(_) => HandleKind::Memory,
            Self::Agent(_) => HandleKind::Agent,
            Self::Task(_) => HandleKind::Task,
            Self::ChangeSet(_) => HandleKind::Changeset,
        }
    }

    /// Its identity, as a saved document spells it.
    #[must_use]
    pub fn id(&self) -> String {
        match self {
            Self::Artifact(id) => id.to_string(),
            Self::Process(id) => id.to_string(),
            Self::Memory(id) => id.to_string(),
            Self::Agent(id) => id.to_string(),
            Self::Task(id) => id.to_string(),
            Self::ChangeSet(id) => id.to_string(),
        }
    }
}

/// The media types an execution's display may keep, a closed list.
///
/// **Provisional**: the types a client can use and the host can describe.
/// A representation of any other type, a script's or a widget's among them,
/// is dropped and named in the execution's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub enum DisplayMediaType {
    /// A PNG image.
    #[serde(rename = "image/png")]
    ImagePng,
    /// A JPEG image.
    #[serde(rename = "image/jpeg")]
    ImageJpeg,
    /// A GIF image.
    #[serde(rename = "image/gif")]
    ImageGif,
    /// A WebP image.
    #[serde(rename = "image/webp")]
    ImageWebp,
    /// An SVG image, which can carry script: a client renders it only with
    /// scripts and the network off, or shows the plain-text form.
    #[serde(rename = "image/svg+xml")]
    ImageSvgXml,
    /// HTML, which can carry script, rendered as SVG is.
    #[serde(rename = "text/html")]
    TextHtml,
    /// Markdown.
    #[serde(rename = "text/markdown")]
    TextMarkdown,
    /// Plain text: the form every client can show.
    #[serde(rename = "text/plain")]
    TextPlain,
    /// JSON.
    #[serde(rename = "application/json")]
    ApplicationJson,
}

impl DisplayMediaType {
    /// Every type, in declaration order.
    pub const ALL: [Self; 9] = [
        Self::ImagePng,
        Self::ImageJpeg,
        Self::ImageGif,
        Self::ImageWebp,
        Self::ImageSvgXml,
        Self::TextHtml,
        Self::TextMarkdown,
        Self::TextPlain,
        Self::ApplicationJson,
    ];

    /// The media type as written.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImagePng => "image/png",
            Self::ImageJpeg => "image/jpeg",
            Self::ImageGif => "image/gif",
            Self::ImageWebp => "image/webp",
            Self::ImageSvgXml => "image/svg+xml",
            Self::TextHtml => "text/html",
            Self::TextMarkdown => "text/markdown",
            Self::TextPlain => "text/plain",
            Self::ApplicationJson => "application/json",
        }
    }

    /// The type `name` spells, or `None` for one a display does not keep.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// One representation of a display, as `kernel.display.produced` records it:
/// its media type, its size and the `DISPLAY` artifact holding its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DisplayRepresentation {
    /// What it is.
    pub media_type: DisplayMediaType,
    /// Its size in bytes.
    pub size: u64,
    /// The artifact holding it.
    pub artifact_id: ArtifactId,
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
    fn a_handle_of_an_unknown_kind_or_a_foreign_identity_is_no_handle() {
        // A handle names an identity of its own kind, and what does not parse
        // is dropped HANDLE_INVALID.
        let memory = MemoryId::generate();
        let parsed = HostHandle::parse("memory", &memory.to_string()).expect("a memory handle");
        assert_eq!(parsed, HostHandle::Memory(memory));
        assert_eq!(parsed.kind(), HandleKind::Memory);
        assert_eq!(parsed.id(), memory.to_string());
        for kind in HandleKind::ALL {
            assert_eq!(HandleKind::parse(kind.as_str()), Some(kind));
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                serde_json::json!(kind.as_str()),
                "the wire spelling is the document's"
            );
        }
        assert!(
            HostHandle::parse("agent", &memory.to_string()).is_none(),
            "a memory's identity is not an agent's"
        );
        assert!(HostHandle::parse("workspace", "workspace_1").is_none());
        assert!(HostHandle::parse("changeset", "").is_none());
        let changeset = ChangeSetId::generate();
        assert_eq!(
            HostHandle::parse("changeset", &changeset.to_string()),
            Some(HostHandle::ChangeSet(changeset))
        );
    }

    #[test]
    fn a_display_keeps_only_the_media_types_it_can_describe() {
        // Nine types, provisional; a script's or a widget's is not among them.
        for media in DisplayMediaType::ALL {
            assert_eq!(DisplayMediaType::parse(media.as_str()), Some(media));
            assert_eq!(
                serde_json::to_value(media).unwrap(),
                serde_json::json!(media.as_str())
            );
        }
        assert!(DisplayMediaType::parse("application/javascript").is_none());
        assert!(DisplayMediaType::parse("application/vnd.jupyter.widget-view+json").is_none());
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

    // A kernel ended for idleness and one ended for the host's bound are two
    // reasons of their own, spelled spells them, and either ends a kernel as
    // every reason does.
    #[test]
    fn idleness_and_the_hosts_bound_are_end_reasons_of_their_own() {
        for (reason, spelled) in [
            (KernelEndReason::Idle, "IDLE"),
            (KernelEndReason::Evicted, "EVICTED"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), spelled);
            assert_ne!(reason, KernelEndReason::Shutdown);
            assert_ne!(reason, KernelEndReason::HostLost);
            let mut ended = kernel();
            ended.status = KernelStatus::Ended;
            ended.ended_at = Some(Timestamp::UNIX_EPOCH);
            ended.end_reason = Some(reason);
            assert!(ended.validate().is_ok());
            ended.ended_at = None;
            assert!(ended.validate().is_err(), "an end and its reason together");
        }
    }
}
