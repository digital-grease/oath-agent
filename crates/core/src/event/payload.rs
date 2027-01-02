//! Typed event payloads.
//!
//! Each event's payload is a typed structure, never a generic blob. The
//! `#[serde(rename)]` on each variant is the durable identifier written to the
//! ledger; the Rust variant name is a display form that maps to it.
//!
//! # Serialization
//!
//! [`DomainEvent`] is adjacently tagged: `{"type": "...", "data": {...}}`. The
//! tag values are exactly the [`EventType`] names stored in the ledger's `type`
//! column, so the same derive serves both whole-envelope JSONL export and
//! split type/payload storage.

use serde::{Deserialize, Serialize};

use super::envelope::{EventType, SchemaVersion};
use crate::artifact::ContentDigest;
use crate::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalRisk, Capability, CapabilityGrant,
    DelegationPolicy, DenialReason, GrantConstraints, GrantIssuer, GrantLifetime, GrantSubject,
    PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceScope,
};
use crate::ids::{
    AgentId, ApprovalRequestId, ArtifactId, ChangeSetId, ContextCheckpointId, ContextDemandId,
    ContextManifestId, DeploymentId, EventId, GrantId, InferenceIntentId, InvocationId,
    KernelEnvironmentId, KernelId, KernelSnapshotId, ModelId, OperationId, PolicyRuleId,
    PrincipalId, ProcessId, PublishJournalId, RouteDecisionId, SandboxId, SessionId,
    SettingProposalId, TaskId, TurnId, WorkspaceId, WorkspaceTrustId,
};
use crate::inference::{
    FinishReason, OutputRejectionReason, ReasoningIntensity, StructuredOutputMechanism, Usage,
};
use crate::kernel::{KernelEndReason, KernelSnapshot, PythonKernel, SkippedVariable};
use crate::operation::{OperationResolution, OperationStatus, RecoveryStrategy};
use crate::process::{CommandLine, LimitReached, ProcessLifecycleClass, ProcessStatus};
use crate::sandbox::{
    CoverKind, CoverOutcome, ProtectedPathKind, QuarantineOutcome, SandboxBackendKind,
    SandboxDenialReason, SyscallFilter,
};
use crate::session::{LoopOutcome, TurnStatus};
use crate::task::{TaskStateField, TaskStatus};
use crate::time::Timestamp;

pub use super::memory::{
    EmbeddingSpaceCreated, MemoryConsolidationCompleted, MemoryConsolidationStarted, MemoryCreated,
    MemoryCurated, MemoryEvidenceAdded, MemoryExpired, MemoryForgotten, MemoryIndexRebuilt,
    MemoryProposalCreated, MemoryProposalRefused, MemoryRecalled, MemoryRelationAdded,
    MemoryRetentionChanged, MemoryRetracted, MemoryScopeQuestionAnswered,
    MemoryScopeQuestionRaised, MemoryScopeQuestionWithdrawn, MemorySuperseded, MemoryVerified,
    RecallChannel, RecallPath, SessionClosed,
};
use crate::workspace::{
    FileChangeKind, Workspace, WorkspaceBackendKind, WorkspaceChangeSet, WorkspaceMode,
    WorkspaceStatus, WorkspaceTrust, WorkspaceTrustSubject,
};

/// The largest text an event payload may carry inline.
///
/// Large logs, diffs, reports, traces, snapshots and screenshots MUST NOT be
/// stored inline in event payloads. This bound turns that rule into something a
/// test can check.
///
/// **Provisional.** The rule is fixed but the number is not. 8 KiB is large
/// enough for ordinary chat turns and small enough that a captured build log
/// cannot slip through. Revisit with real workloads.
pub const MAX_INLINE_CONTENT_BYTES: usize = 8 * 1024;

/// Text that is either small enough to inline or held as an artifact.
///
/// # What is and is not guaranteed
///
/// The variants are `#[non_exhaustive]`, so code outside this crate cannot build
/// one with a struct literal and must go through [`ContentRef::inline`] or
/// [`ContentRef::artifact`], both of which enforce
/// [`MAX_INLINE_CONTENT_BYTES`].
///
/// Deserialization is deliberately **not** bounded. The ledger is append-only,
/// and rejecting a payload an older build legitimately wrote would make history
/// unreadable to fix a write-side problem on the read side. The enforcement
/// point for what actually reaches the ledger is the event writer's own bound,
/// which refuses an oversized payload at commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ContentRef {
    /// Content small enough to live in the payload.
    #[non_exhaustive]
    Inline {
        /// The content.
        text: String,
    },
    /// Content that lives in the artifact store.
    #[non_exhaustive]
    Artifact {
        /// Where the content lives.
        artifact_id: ArtifactId,
        /// A bounded observation of it, for readers that will not fetch it.
        digest_text: String,
    },
}

impl ContentRef {
    /// Inline `text`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::TooLarge`] when `text` exceeds
    /// [`MAX_INLINE_CONTENT_BYTES`]. Put it in the artifact store instead.
    pub fn inline(text: impl Into<String>) -> crate::DomainResult<Self> {
        let text = text.into();
        if text.len() > MAX_INLINE_CONTENT_BYTES {
            return Err(crate::DomainError::TooLarge {
                field: "event payload inline content",
                limit: MAX_INLINE_CONTENT_BYTES as u64,
                actual: text.len() as u64,
            });
        }
        Ok(Self::Inline { text })
    }

    /// Reference content held in the artifact store, with a bounded digest.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::TooLarge`] when the digest text itself
    /// exceeds [`MAX_INLINE_CONTENT_BYTES`].
    pub fn artifact(
        artifact_id: ArtifactId,
        digest_text: impl Into<String>,
    ) -> crate::DomainResult<Self> {
        let digest_text = digest_text.into();
        if digest_text.len() > MAX_INLINE_CONTENT_BYTES {
            return Err(crate::DomainError::TooLarge {
                field: "event payload artifact digest",
                limit: MAX_INLINE_CONTENT_BYTES as u64,
                actual: digest_text.len() as u64,
            });
        }
        Ok(Self::Artifact {
            artifact_id,
            digest_text,
        })
    }

    /// The artifact holding the full content, when there is one.
    #[must_use]
    pub const fn artifact_id(&self) -> Option<ArtifactId> {
        match self {
            Self::Inline { .. } => None,
            Self::Artifact { artifact_id, .. } => Some(*artifact_id),
        }
    }
}

/// A session came into existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionCreated {
    /// The new session.
    pub session_id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The session it was forked from (lineage, not copying).
    pub parent_session_id: Option<SessionId>,
    /// The point in the parent's history it diverged at.
    pub fork_cursor: Option<crate::checkpoint::LedgerCursor>,
}

/// The user said something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct UserMessageReceived {
    /// What was said.
    pub content: ContentRef,
    /// What the person's editor attached to it, each stored whole. Absent from
    /// a message sent with none, and from every record written before editors
    /// could attach anything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<EditorAttachment>,
    /// The files the person gave with it, each stored whole: looked at first by the turn it
    /// starts. Absent from a message given none, and from every record written before one
    /// could be.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<GivenFile>,
    /// The MCP prompt the person invoked with it, the integration, the
    /// prompt and the arguments they gave, as their words. What the server
    /// answered is not here: it is stored as an artifact and compiled as the
    /// server's. Absent from a message that invoked none, and from every record
    /// written before a message could invoke one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_prompt: Option<crate::extension::IntegrationPromptInvocation>,
    /// What the server answered to [`Self::integration_prompt`], stored as
    /// artifacts this event names, so the server's words are kept apart
    /// from the person's and a deletion finds them. Present exactly with an
    /// invocation; absent otherwise, and from every record written before this
    /// field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_prompt_answer: Option<IntegrationPromptAnswer>,
}

impl UserMessageReceived {
    /// The artifacts it lives in: its own content's, each attachment's and file's, a prompt's
    /// answer, and each medium in that.
    #[must_use]
    pub fn artifacts(&self) -> Vec<ArtifactId> {
        let answer = self.integration_prompt_answer.iter().flat_map(|answer| {
            answer
                .content
                .artifact_id()
                .into_iter()
                .chain(answer.media.iter().copied())
        });
        self.content
            .artifact_id()
            .into_iter()
            .chain(self.attachments.iter().map(|a| a.artifact_id))
            .chain(self.files.iter().map(|file| file.artifact_id))
            .chain(answer)
            .collect()
    }
}

/// What an MCP server answered to a person's invocation of one of its
/// prompts: its messages, rendered with the role the server gave each and
/// stored whole as an artifact, with a bounded excerpt; and each image, audio
/// clip or binary resource among them, stored as an artifact of its own. The
/// server's words, compiled as external evidence for the turn the message
/// starts and never as the person's or the agent's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationPromptAnswer {
    /// The rendered messages, always an artifact.
    pub content: ContentRef,
    /// The media and binary resources among them, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<ArtifactId>,
    /// How many messages the server sent.
    pub messages: u32,
}

/// Content a person's editor attached to a message, as the editor showed it
/// and perhaps unsaved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EditorAttachment {
    /// Its contents.
    pub artifact_id: ArtifactId,
    /// The URI the editor gave it.
    pub uri: String,
    /// Its media type, as the editor gave it, or `text/plain` where it gave
    /// none.
    pub media_type: String,
}

/// A file a person gave with a message or an answer, read as they read it and stored whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GivenFile {
    /// Its contents, without its password where it had one.
    pub artifact_id: ArtifactId,
    /// What it is called.
    pub name: String,
    /// Its media type, by what it holds.
    pub media_type: String,
    /// Where it was, where it was a file of the person's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Whether it had a password, which its contents are kept without: it is given back to nobody
    /// who did not give it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub was_locked: bool,
}

/// A continuation cycle began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnStarted {
    /// The turn.
    pub turn_id: TurnId,
    /// What triggered the continuation.
    pub trigger_event_id: EventId,
    /// Whether a person watches it, for a root turn. Absent on a child's turn
    /// and on every turn recorded before turns recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<crate::session::TurnIntent>,
    /// The budget it runs within, inserted in the same commit, set exactly
    /// where `intent` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_id: Option<crate::ids::BudgetId>,
}

/// The pre-route context demand was estimated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextDemandPlanned {
    /// The demand record.
    pub context_demand_id: ContextDemandId,
    /// Approximate tokens the mandatory material needs.
    pub estimated_mandatory_tokens: u64,
    /// Approximate tokens the desired material would additionally use.
    pub estimated_desired_tokens: u64,
    /// Tokens the response is expected to need.
    pub expected_output_tokens: u64,
}

/// A model and deployment were chosen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RouteSelected {
    /// The decision record, which carries candidates and exclusions.
    pub route_decision_id: RouteDecisionId,
    /// The intent being routed.
    pub inference_intent_id: InferenceIntentId,
    /// The model chosen.
    pub selected_model_id: ModelId,
    /// The deployment chosen.
    pub selected_deployment_id: DeploymentId,
    /// The effort requested.
    pub reasoning_effort: ReasoningIntensity,
    /// The level a person preferred, where one was, which `reasoning_effort`
    /// meets exactly or by the nearest level the deployment offers. Absent from
    /// every decision made before it existed, and from one no preference
    /// shaped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_asked: Option<ReasoningIntensity>,
}

/// Final context compilation began, against a known route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextCompilationStarted {
    /// The demand being satisfied.
    pub context_demand_id: ContextDemandId,
    /// The route whose constraints compilation runs against.
    pub route_decision_id: RouteDecisionId,
}

/// Final context compilation produced a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextCompiled {
    /// The manifest.
    pub context_manifest_id: ContextManifestId,
    /// How many fragments were kept.
    pub selected_fragment_count: u32,
    /// How many candidates were dropped.
    pub excluded_candidate_count: u32,
    /// Tokens allocated to input.
    pub input_budget: u64,
    /// Tokens held back for output.
    pub output_reserve: u64,
}

/// A delegated task was created.
///
/// On the new task's stream. Its contract and initial state commit with it as
/// rows; the event names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskCreated {
    /// The task.
    pub task_id: crate::ids::TaskId,
    /// The task it was delegated from.
    pub parent_task_id: Option<crate::ids::TaskId>,
    /// The agent responsible for it.
    pub assigned_agent_id: Option<crate::ids::AgentId>,
    /// The task it continues: a lost child's, which its parent restarted.
    /// Absent otherwise, and on every event written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues_task_id: Option<crate::ids::TaskId>,
    /// The task it was forked from, the parent session's root task whose
    /// contract a fork copied. Absent otherwise, and on every event written
    /// before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from_task_id: Option<crate::ids::TaskId>,
}

/// An agent instance was admitted.
///
/// On the agent's stream; exposed to clients, so a client can show a child
/// start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentAdmitted {
    /// The instance.
    pub agent_id: crate::ids::AgentId,
    /// The profile version it was made from.
    pub profile_id: crate::ids::AgentProfileId,
    /// Its task.
    pub task_id: crate::ids::TaskId,
    /// Its parent, absent for a root.
    pub parent_agent_id: Option<crate::ids::AgentId>,
    /// The root of its tree.
    pub root_agent_id: crate::ids::AgentId,
    /// Its distance from the root.
    pub depth: u32,
    /// Its budget.
    pub budget_id: Option<crate::ids::BudgetId>,
    /// The workspace or view it works against.
    pub workspace_id: Option<WorkspaceId>,
    /// The lost instance it restarts. Absent otherwise, and on every event
    /// written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_of: Option<crate::ids::AgentId>,
}

/// An agent's first turn began. On the agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentStarted {
    /// The agent.
    pub agent_id: crate::ids::AgentId,
    /// Its first turn.
    pub turn_id: TurnId,
}

/// An agent ended.
///
/// On the agent's stream; exposed to clients, so a client can show a child
/// finish. Commits with its budget's release, its grants' revocation and its
/// view's end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentEnded {
    /// The agent.
    pub agent_id: crate::ids::AgentId,
    /// How it ended.
    pub status: crate::agent::AgentResultStatus,
}

/// A child's, a remote task's or a program's result was recorded.
///
/// A child's is on the agent's stream, caused by its `agent.ended`; a remote
/// task's on its local task's, with its `remote_task.ended`, and a program's
/// on its own local task's, with its `program_task.ended`. A joined parent
/// turn's `turn.resumed` is caused by this. The result itself is a row and
/// an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentResultRecorded {
    /// The result.
    pub result_id: crate::ids::AgentResultId,
    /// The child, for a child's result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<crate::ids::AgentId>,
    /// The remote task, for a remote agent's result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_task_id: Option<crate::ids::RemoteTaskId>,
    /// The program's task, for a program agent's result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<crate::ids::ProgramTaskId>,
    /// Its task.
    pub task_id: crate::ids::TaskId,
    /// How it ended.
    pub status: crate::agent::AgentResultStatus,
    /// The whole result, stored.
    pub artifact_id: ArtifactId,
}

/// A child's budget was carved from its parent's. On the child agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BudgetAllocated {
    /// The budget.
    pub budget_id: crate::ids::BudgetId,
    /// What it belongs to.
    pub owner: crate::budget::BudgetOwner,
    /// The budget it was carved from.
    pub parent_budget_id: Option<crate::ids::BudgetId>,
    /// Its ceilings.
    pub limits: crate::budget::ResourceLimits,
}

/// A child's unspent allocation returned, with what it spent. On the child
/// agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BudgetReleased {
    /// The budget.
    pub budget_id: crate::ids::BudgetId,
    /// What its agent spent.
    pub spent: crate::agent::AgentUsage,
}

/// A working-memory item was noted.
///
/// Names the artifact holding its words, never the words, so expiry can purge
/// them without rewriting an event. On its agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkingMemoryItemCreated {
    /// The item.
    pub item_id: crate::ids::WorkingMemoryItemId,
    /// Its agent.
    pub agent_id: crate::ids::AgentId,
    /// Its task.
    pub task_id: crate::ids::TaskId,
    /// What kind of note.
    pub kind: crate::memory::WorkingMemoryKind,
    /// The artifact holding its words: the note call's stored arguments.
    pub content_artifact_id: ArtifactId,
}

/// A working-memory item expired, its words removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkingMemoryItemExpired {
    /// The item.
    pub item_id: crate::ids::WorkingMemoryItemId,
}

/// A verifier's verdict on a change set was recorded.
///
/// On the stream of the change set's workspace; commits with the verifier's
/// `agent.result.recorded` and, on a pass, the change set's move to
/// `REVIEWED` with its revision pinned. Exposed to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetVerified {
    /// The verdict's record.
    pub verification_id: crate::ids::ChangeSetVerificationId,
    /// What was verified.
    pub changeset_id: ChangeSetId,
    /// The verifier child; for a verdict a program gave, the agent that
    /// delegated its task.
    pub verifier_agent_id: AgentId,
    /// The program's task that gave it, where a program was the verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<crate::ids::ProgramTaskId>,
    /// Its result.
    pub result_id: crate::ids::AgentResultId,
    /// What it found.
    pub verdict: crate::workspace::Verdict,
    /// The target's revision its view was made from.
    pub target_revision: String,
    /// What the host found of its checks: each `PASSED` check it bound to a
    /// command the verifier ran in its view that exited 0. Additive: absent
    /// when there is none, and from every verdict recorded before evidence was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<crate::workspace::VerificationEvidence>,
}

impl From<&crate::workspace::ChangeSetVerification> for ChangeSetVerified {
    fn from(verification: &crate::workspace::ChangeSetVerification) -> Self {
        Self {
            verification_id: verification.id,
            changeset_id: verification.changeset_id,
            verifier_agent_id: verification.verifier_agent_id,
            program_task_id: verification.program_task_id,
            result_id: verification.result_id,
            verdict: verification.verdict,
            target_revision: verification.target_revision.clone(),
            evidence: verification.evidence.clone(),
        }
    }
}

/// A message was sent between a parent and one of its children.
///
/// On the recipient's stream, caused by the sending call; carries the body
/// inline, its words having passed the secret gate before the call was
/// recorded. Exposed to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentMessageSent {
    /// The message.
    pub message_id: crate::ids::AgentMessageId,
    /// Its sender.
    pub from_agent_id: AgentId,
    /// Its recipient.
    pub to_agent_id: AgentId,
    /// The sender's task.
    pub task_id: crate::ids::TaskId,
    /// What it is for.
    pub r#type: crate::agent::MessageType,
    /// Its words.
    pub body: String,
    /// What it points at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<crate::agent::MessageReference>,
    /// The question an answer answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<crate::ids::AgentMessageId>,
    /// How soon to read it.
    pub priority: crate::agent::MessagePriority,
}

impl TryFrom<&crate::agent::AgentMessage> for AgentMessageSent {
    type Error = crate::error::DomainError;

    /// A message between two agents; one with a remote task at an end is
    /// told by [`RemoteTaskMessageReceived`] or [`RemoteTaskMessageSent`], and
    /// one with a program's by [`ProgramMessageReceived`] or
    /// [`ProgramMessageSent`].
    fn try_from(message: &crate::agent::AgentMessage) -> Result<Self, Self::Error> {
        let (Some(from_agent_id), Some(to_agent_id)) = (message.from_agent_id, message.to_agent_id)
        else {
            return Err(crate::error::DomainError::Malformed {
                field: "agent_message.remote_task_id",
                reason: "a message with a remote task is not sent between agents",
            });
        };
        Ok(Self {
            message_id: message.id,
            from_agent_id,
            to_agent_id,
            task_id: message.task_id,
            r#type: message.r#type,
            body: message.body.clone(),
            references: message.references.clone(),
            in_reply_to: message.in_reply_to,
            priority: message.priority,
        })
    }
}

/// A message entered a context sent to its recipient's model, and is read. On
/// the recipient's stream; sets its `read_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentMessageRead {
    /// The message.
    pub message_id: crate::ids::AgentMessageId,
}

/// Why an extension was recorded as installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InstallCause {
    /// The host found it, or a new version of it, where it reads extensions.
    Discovered,
    /// A person installed an executable skill.
    Installed,
}

/// An extension was found, or a new version of one, or a person installed
/// one. On the extension's stream; inserts or updates its row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionInstalled {
    /// The extension.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity.
    pub identity: crate::extension::ExtensionIdentity,
    /// Where it was read from.
    pub source: crate::extension::ExtensionSource,
    /// Found, or installed by a person.
    pub cause: InstallCause,
}

/// A person enabled an extension at the digest it had. On the extension's
/// stream, attributed to the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionEnabled {
    /// The extension.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity, whose digest is what was enabled.
    pub identity: crate::extension::ExtensionIdentity,
    /// The person who enabled it.
    pub enabled_by: PrincipalId,
    /// What they let it do, for a server their editor passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<crate::extension::EditorServerReach>,
}

/// Why an extension was disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DisableCause {
    /// A person disabled it.
    Person,
    /// Its digest no longer matches the one a person enabled.
    DigestChanged,
}

/// An extension was disabled. On its stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionDisabled {
    /// The extension.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity.
    pub identity: crate::extension::ExtensionIdentity,
    /// By a person, or because its digest changed.
    pub cause: DisableCause,
    /// The person who disabled it, for [`DisableCause::Person`] only.
    pub disabled_by: Option<PrincipalId>,
}

/// A person no longer lets a server an editor passed run in a folder, though no session's editor passes it
/// now: what they let it do there is forgotten, and it is asked about if it comes again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EditorServerForgotten {
    /// The folder.
    pub folder: String,
    /// Its name, as its editor had it.
    pub name: String,
    /// The person.
    pub forgotten_by: PrincipalId,
}

/// A runtime plugin's run was launched, `STARTING`. On the plugin's extension
/// stream, committed with its process's `process.started`, since its process
/// and its sandbox are its run's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionPluginStarted {
    /// The run.
    pub instance_id: crate::ids::PluginInstanceId,
    /// The plugin.
    pub extension_id: crate::ids::ExtensionId,
    /// The installed identity it runs.
    pub identity: crate::extension::ExtensionIdentity,
}

/// A runtime plugin's run changed health: it agreed its interfaces and
/// serves, `RUNNING`; it failed, `UNHEALTHY`; or it recovered. On the plugin's
/// extension stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionPluginHealthChanged {
    /// The run.
    pub instance_id: crate::ids::PluginInstanceId,
    /// Its status now: `RUNNING` or `UNHEALTHY`.
    pub status: crate::plugin::PluginInstanceStatus,
    /// The interfaces the run agreed, empty until it has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<crate::plugin::AgreedInterface>,
    /// Why, in the host's words.
    pub reason: String,
}

/// A runtime plugin's run ended. On the plugin's extension stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExtensionPluginStopped {
    /// The run.
    pub instance_id: crate::ids::PluginInstanceId,
    /// Why, in the host's words.
    pub reason: String,
}

/// An agent activated a declarative skill for its task. On the agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SkillActivated {
    /// The skill.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity, whose digest is what is compiled.
    pub identity: crate::extension::ExtensionIdentity,
    /// The agent.
    pub agent_id: crate::ids::AgentId,
    /// Its task.
    pub task_id: crate::ids::TaskId,
}

/// An agent loaded one of an active skill's files. On the agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SkillReferenceLoaded {
    /// The skill.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity.
    pub identity: crate::extension::ExtensionIdentity,
    /// The agent.
    pub agent_id: crate::ids::AgentId,
    /// Its task.
    pub task_id: crate::ids::TaskId,
    /// The file, relative to the skill.
    pub path: String,
}

/// An MCP server's tools were listed. On the integration's stream; replaces its
/// tool rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationCatalogUpdated {
    /// The integration.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity.
    pub identity: crate::extension::ExtensionIdentity,
    /// The catalog's new version.
    pub catalog_version: u64,
    /// How many tools the server listed.
    pub listed: u32,
    /// How many were new.
    pub added: u32,
    /// How many it no longer lists.
    pub removed: u32,
    /// How many resources and resource templates it listed. Additive: 0, and
    /// absent, when it lists none, or before the host asks for them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resources: u32,
    /// How many prompts it listed. Additive, as `resources` is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prompts: u32,
    /// The tools, by remote name, whose definition, their description or
    /// input schema as the server sent them, changed since the listing
    /// before, beside the counts of those `added` and `removed`, in name order,
    /// at most [`Self::MAX_CHANGED_NAMED`]. Additive: empty, and absent, for a
    /// listing that changed none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<String>,
    /// How many more changed than `changed` names, so a listing that changed
    /// more than it can name says so rather than reading as fewer. Additive:
    /// 0, and absent, when `changed` names them all.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub changed_unnamed: u32,
}

impl IntegrationCatalogUpdated {
    /// The most tools `changed` names.
    ///
    /// **Provisional**: a tool's remote name is a server's, at most the 64
    /// characters its local name allows and so at most 256 bytes, and the event
    /// writer refuses a payload past 64 KiB, which would refuse the listing
    /// itself. 64 names are at most 16 KiB, a quarter of the bound, and more
    /// than a listing of a large server's tools changes at once in practice;
    /// past them the rest are counted in `changed_unnamed`, and `oath extension
    /// tools` lists each held back.
    pub const MAX_CHANGED_NAMED: usize = 64;
}

/// A remote agent's card was read and differs from the one recorded before
/// it, or is the first. On the integration's stream. A remote agent enabled at
/// another card's digest is disabled in the same commit, by
/// `extension.disabled` with the cause `DIGEST_CHANGED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationCardRecorded {
    /// The integration.
    pub extension_id: crate::ids::ExtensionId,
    /// Its full identity: its configuration's, under which the card was read.
    pub identity: crate::extension::ExtensionIdentity,
    /// What the card declared, and where it is stored.
    pub card: crate::remote_agent::RemoteAgentCard,
    /// How many different cards have now been recorded for it.
    pub card_version: u64,
}

/// A task was delegated to a remote agent and recorded, before its send
/// left the host. On the stream of the local task carrying its contract,
/// committed with that task's `task.created` and its budget's
/// `budget.allocated`; the send's own `operation.dispatched` follows in a
/// commit of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteTaskCreated {
    /// The record as created: sent, with nothing yet heard.
    pub remote_task: crate::remote_agent::RemoteTask,
}

/// A remote agent reported a remote task's state, or named it in answer to
/// its send. On the local task's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteTaskUpdated {
    /// The remote task.
    pub remote_task_id: crate::ids::RemoteTaskId,
    /// The state it reported.
    pub state: crate::remote_agent::RemoteTaskState,
    /// The remote agent's identity for it, when this is the answer to its
    /// send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
    /// The context the remote agent placed it in, when this is the answer to
    /// its send and it named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
}

/// A remote task ended, as this host records it. On the local task's stream,
/// committed with the local task's end and, for one taken as a task or answered
/// with a message, its result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteTaskEnded {
    /// The remote task.
    pub remote_task_id: crate::ids::RemoteTaskId,
    /// How it ended.
    pub ending: crate::remote_agent::RemoteTaskEnding,
    /// The state the remote agent last reported, if it reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<crate::remote_agent::RemoteTaskState>,
    /// What the remote agent sent with its end, each stored as an artifact
    /// of this host's, which its result names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ArtifactId>,
    /// The remote agent's identity for the task, when its answer to the send
    /// already ended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
    /// The context it placed the task in, with that answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
}

/// A task was given to a program agent and recorded, before its view was made
/// or anything started. On the stream of the local task carrying its
/// contract, committed with that task's `task.created` and its budget's
/// `budget.allocated`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramTaskCreated {
    /// The record as created: nothing started.
    pub program_task: crate::program_agent::ProgramTask,
    /// What the project sets for the program that this host starts none of, each
    /// by its path in the project: hooks, servers and plugins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_run: Vec<String>,
}

/// A program agent's process is about to start on its task, in the view made
/// for it, or to take a paused one up again there. On the local task's stream,
/// after the process's `process.started` and before it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramTaskStarted {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The view it works in.
    pub workspace_id: WorkspaceId,
    /// Its process.
    pub process_id: ProcessId,
    /// Which run of it this is, from 1.
    pub run: u32,
    /// How long it had worked before this run, in milliseconds.
    #[serde(default)]
    pub worked_ms: u64,
}

/// How far a program's task had come when it did something, kept with that, so
/// that a host that dies loses neither its time nor what it had used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramSoFar {
    /// How long it had worked in all, in milliseconds.
    pub worked_ms: u64,
    /// What it said it had used in all.
    pub used: crate::program_agent::ProgramReport,
}

/// A program said it began a step of its work. On the local task's stream, once
/// for a step and only for one not already ended when it was first heard of;
/// its words are the program's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramStepBegan {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// What kind of step it is.
    pub kind: crate::program_agent::ProgramStepKind,
    /// The program's title for it.
    pub title: String,
}

/// A question a program asked is waited on no more: it was given an answer, by
/// the agent that delegated its task or by its person, or let go of. On the
/// local task's stream. One it was paused with stays open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramQuestionSettled {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The question.
    pub message_id: crate::ids::AgentMessageId,
    /// Whether it was answered, rather than let go of.
    pub answered: bool,
}

/// A program's conversation opened, so its task can be taken up again from
/// here on. On the local task's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramConversationOpened {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The program's identity for the conversation.
    pub conversation_id: String,
    /// The model the program says it uses, if it says one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The effort it says it uses, if it says one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The version the program said it was, if it said one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_version: Option<String>,
}

/// A program's task was paused: its program ended or was ended, its view and
/// its conversation kept. On the local task's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramTaskPaused {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// Why, since when, and until when if that is known.
    pub pause: crate::program_agent::ProgramPause,
    /// How long it has worked in all, in milliseconds.
    pub worked_ms: u64,
    /// What the program said it has used in all, if it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<crate::program_agent::ProgramReport>,
}

/// What a program's task goes on with was changed: given more to use, another
/// model, or leave to go on by itself once its plan returns. On the local
/// task's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramTaskExtended {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// What it may use now, in all.
    pub limits: crate::program_agent::ProgramLimits,
    /// The model it goes on with, where another was named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The effort it goes on with, where another was named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// How it goes on, where it was paused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goes_on: Option<crate::program_agent::ProgramGoesOn>,
}

/// What its person told a program reached it: it was put into a prompt of its
/// conversation. What an agent tells it is read as any message is. On the local
/// task's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramPersonMessageRead {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The `program_task.person_message.sent` that recorded the words.
    pub sent: EventId,
}

/// A program said it finished a step of its work. On the local task's stream;
/// its words are the program's, and no record of what was done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramStepEnded {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The step.
    pub step: crate::program_agent::ProgramStep,
    /// Whether its beginning was recorded before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub began: bool,
    /// How far its task had come by then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub so_far: Option<ProgramSoFar>,
}

/// A program said something as it worked: its words between two of its steps,
/// whole. On the local task's stream; they are the program's, past the secret
/// gate, and never instruct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramSaid {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// Its words, in an artifact where they are long.
    pub content: ContentRef,
    /// How far its task had come by then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub so_far: Option<ProgramSoFar>,
}

/// A program gave its report, checked against its task's contract, and it was
/// kept. The last one given stands. On the local task's stream, referencing the
/// report's artifact and those of the files it named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramReported {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The whole report.
    pub artifact_id: ArtifactId,
}

/// How far along one entry of a program's plan is. Closed; a word this host
/// does not know is [`ProgramPlanStatus::Pending`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramPlanStatus {
    /// Not begun.
    #[default]
    Pending,
    /// Under way.
    InProgress,
    /// Done, as the program says.
    Completed,
}

/// One entry of a program's plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramPlanEntry {
    /// What it means to do, past the secret gate and cut to
    /// [`crate::program_agent::ProgramStep::MAX_TITLE_BYTES`].
    pub title: String,
    /// How far along it is.
    pub status: ProgramPlanStatus,
}

/// A program said what it means to do, or how far along it is: its plan as it
/// now is, whole. On the local task's stream; its words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramPlanned {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// Its plan, in its order.
    pub entries: Vec<ProgramPlanEntry>,
}

/// A program's task ended, as this host records it. On the local task's
/// stream, committed with the local task's end and, for one that started, its
/// result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramTaskEnded {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// How it ended.
    pub ending: crate::program_agent::ProgramTaskEnding,
    /// How long it worked in all, in milliseconds.
    pub worked_ms: u64,
    /// What the program said it used in all, if it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<crate::program_agent::ProgramReport>,
}

/// A program asked the agent that delegated its task something, and the
/// question was recorded as a message to that agent. On the receiving agent's
/// stream; its words are the program's, past the secret gate, and never
/// instruct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramMessageReceived {
    /// The message.
    pub message_id: crate::ids::AgentMessageId,
    /// The program's task it came from.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The agent it is to: the one that delegated the task.
    pub to_agent_id: AgentId,
    /// The local task carrying the contract.
    pub task_id: crate::ids::TaskId,
    /// What it is for.
    pub r#type: crate::agent::MessageType,
    /// Its words, the question's choices with them.
    pub body: String,
    /// The question it answers, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<crate::ids::AgentMessageId>,
    /// Whether this host wrote it of the task, a pause or an end its delegator
    /// is told of, rather than its program saying it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_host: bool,
}

/// The agent that delegated a program's task answered its question or told it
/// more. On the sending agent's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramMessageSent {
    /// The message.
    pub message_id: crate::ids::AgentMessageId,
    /// The agent that sent it.
    pub from_agent_id: AgentId,
    /// The program's task it went to.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// The sender's task.
    pub task_id: crate::ids::TaskId,
    /// What it is for.
    pub r#type: crate::agent::MessageType,
    /// Its words.
    pub body: String,
    /// The question it answers, for an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<crate::ids::AgentMessageId>,
}

/// A person told a program something themselves, as it worked or while its task
/// was paused. On the local task's stream; the agent that delegated the task is
/// shown it as the person's words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramPersonMessageSent {
    /// The program's task.
    pub program_task_id: crate::ids::ProgramTaskId,
    /// Who said it.
    pub principal_id: PrincipalId,
    /// Their words, past the secret gate.
    pub content: ContentRef,
}

/// A remote task asked the agent that delegated it something, and the
/// question was recorded as a message to that agent. On the receiving agent's
/// stream; its words are the remote agent's, past the secret gate, and never
/// instruct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteTaskMessageReceived {
    /// The message.
    pub message_id: crate::ids::AgentMessageId,
    /// The remote task it came from.
    pub remote_task_id: crate::ids::RemoteTaskId,
    /// The agent it is to: the one that delegated the remote task.
    pub to_agent_id: AgentId,
    /// The local task carrying the remote task's contract.
    pub task_id: crate::ids::TaskId,
    /// What it is for.
    pub r#type: crate::agent::MessageType,
    /// Its words.
    pub body: String,
}

/// The agent that delegated a remote task answered its question, and the
/// remote agent took the answer. On the sending agent's stream, after the
/// answer's own `operation.dispatched`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RemoteTaskMessageSent {
    /// The message.
    pub message_id: crate::ids::AgentMessageId,
    /// The agent that sent it.
    pub from_agent_id: AgentId,
    /// The remote task it went to.
    pub remote_task_id: crate::ids::RemoteTaskId,
    /// The sender's task.
    pub task_id: crate::ids::TaskId,
    /// What it is for.
    pub r#type: crate::agent::MessageType,
    /// Its words.
    pub body: String,
    /// The question it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<crate::ids::AgentMessageId>,
}

/// A credential binding declared in configuration was stored or changed. On the
/// system stream; names where the material is read from, never the material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CredentialBindingRecorded {
    /// The binding as stored.
    pub binding: crate::inference::CredentialBinding,
}

/// A stored credential binding is no longer declared. On the system stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CredentialBindingRevoked {
    /// The binding.
    pub binding_id: crate::ids::CredentialBindingId,
    /// Its name.
    pub name: String,
}

/// A model declared in configuration was recorded, or what changed in it. On
/// the system stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceModelRecorded {
    /// The model as recorded. Its `DECLARED` claims are its declaration's,
    /// replacing an earlier declaration's.
    pub model: crate::inference::ModelDescriptor,
}

/// A deployment declared in configuration was recorded, or what changed in
/// it, a price among them. On the system stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceDeploymentRecorded {
    /// The deployment as recorded.
    pub deployment: crate::inference::DeploymentDescriptor,
    /// What its declaration claims of it, `DECLARED`, replacing what an
    /// earlier declaration claimed. A probe's findings are recorded apart.
    pub declared_claims: Vec<crate::inference::CapabilityClaim>,
}

/// A recorded deployment is no longer declared. On the system stream; it is
/// kept, so what used it stays explicable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceDeploymentUnavailable {
    /// The deployment.
    pub deployment_id: crate::ids::DeploymentId,
    /// Its name.
    pub name: String,
}

/// A capability claim was recorded: an operator's declaration, a probe's
/// finding, or a contract suite's pass. On the system stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceCapabilityRecorded {
    /// The claim.
    pub claim: crate::inference::CapabilityClaim,
}

/// A verified claim was withdrawn: a run of the contract suite no longer
/// passed the capability's mandatory checks. On the system stream. Only a
/// verification is withdrawn; what the run found is recorded beside it,
/// discovered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceCapabilityWithdrawn {
    /// Whose capability it was.
    pub subject: crate::inference::ClaimSubject,
    /// Which capability.
    pub capability: String,
    /// The suite version whose run did not pass it.
    pub test_version: String,
}

/// A deployment's health, as this host observes it, changed state. On the
/// system stream. Only changes are recorded; the observations behind them stay
/// in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DeploymentHealthChanged {
    /// The deployment.
    pub deployment_id: crate::ids::DeploymentId,
    /// The state it left.
    pub from: crate::inference::HealthState,
    /// The state it entered.
    pub to: crate::inference::HealthState,
    /// The error class of the call that moved it, if a failure did.
    pub error_class: Option<crate::inference::RetryReason>,
}

/// A turn waits for a provider's limit to pass, no other route able to take
/// its next call. On the invocation's stream, the call that met the limit, or
/// the turn's where it met it before calling. Its wait's end is not recorded:
/// what follows is the call it waited to make.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceWaiting {
    /// The deployment waited for.
    pub deployment_id: crate::ids::DeploymentId,
    /// Its configured name, which the person's words name.
    pub deployment: String,
    /// The limit: its rate, or its provider's load.
    pub error_class: crate::inference::RetryReason,
    /// When it is tried again.
    pub until: Timestamp,
}

/// A model declined to answer, or its provider's policy blocked the request.
/// On the invocation's stream.
///
/// What it had written, and any call it had asked for, is not its answer and is
/// neither kept nor run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceRefused {
    /// The call it was declined in.
    pub invocation_id: InvocationId,
    /// The model, by its configured name.
    pub model: String,
    /// Whether its provider's policy blocked it, which is never sent again,
    /// rather than the model or its safeguards declining.
    pub blocked: bool,
    /// The provider's name for what it was declined for, where it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// What the provider or the model said of it, redacted and kept to
    /// [`InferenceRefused::MESSAGE_CHARS`].
    pub message: String,
    /// The model asked in its place, which the person named beforehand for
    /// that; absent where none was, and the turn ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<String>,
}

impl InferenceRefused {
    /// The most characters of [`Self::message`] kept. **Provisional**: a
    /// provider's explanation is a sentence or two.
    pub const MESSAGE_CHARS: usize = 600;
}

/// Something about how a deployment serves that its person should know and no
/// failure says: on the invocation's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceNoted {
    /// The deployment, by its configured name.
    pub deployment: String,
    /// What it is.
    pub note: crate::inference::ServingNote,
}

/// A route lease began. On the session's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RouteLeaseStarted {
    /// The lease.
    pub lease: crate::inference::RouteLease,
}

/// A route lease ended. On the session's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RouteLeaseEnded {
    /// The lease.
    pub lease_id: crate::ids::RouteLeaseId,
    /// Why.
    pub reason: crate::inference::LeaseEndReason,
}

/// A person pinned a session's routing. On the session's stream, attributed to
/// the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionRoutePinned {
    /// The session.
    pub session_id: SessionId,
    /// The pin.
    pub pin: crate::session::RoutePin,
}

/// A person removed a session's pin. On the session's stream, attributed to the
/// person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionRouteUnpinned {
    /// The session.
    pub session_id: SessionId,
    /// Who removed it.
    pub unpinned_by: PrincipalId,
}

/// A person set the reasoning level of a session's turns, or returned it
/// to the host's default. On the session's stream, attributed to the person;
/// setting the level a session already has records nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionReasoningSet {
    /// The session.
    pub session_id: SessionId,
    /// The level now set; absent where the session returned to the host's
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<crate::inference::ReasoningIntensity>,
    /// Who set it.
    pub set_by: PrincipalId,
}

/// A person set how fast a session's calls are served, or returned it to each
/// deployment's own speed. On the session's stream, attributed to the person;
/// setting the speed a session already has records nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionSpeedSet {
    /// The session.
    pub session_id: SessionId,
    /// The speed now set; absent where the session returned to each
    /// deployment's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<crate::inference::Speed>,
    /// Who set it.
    pub set_by: PrincipalId,
}

/// A session was called something: by its person, its agent, or its first prompt, or its person
/// took back what they called it. On the session's stream, attributed to whoever did; calling it
/// what it is called already records nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionTitleSet {
    /// The session.
    pub session_id: SessionId,
    /// Who called it something.
    pub given_by: crate::session::TitleGiver,
    /// What they call it now; absent where its person took theirs back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// What the session is called from now on, whoever's word that is; absent where nobody's is
    /// left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub called: Option<String>,
}

/// A person paused a session: `ACTIVE` to `PAUSED`. On the session's stream,
/// attributed to the person.
///
/// A paused session starts no model call; what was in flight finishes, and
/// its processes and kernel keep running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionPaused {
    /// The session.
    pub session_id: SessionId,
    /// Who paused it.
    pub paused_by: PrincipalId,
}

/// A person resumed a paused session: `PAUSED` to `ACTIVE`. On the session's
/// stream, attributed to the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionResumed {
    /// The session.
    pub session_id: SessionId,
    /// Who resumed it.
    pub resumed_by: PrincipalId,
}

/// A person archived a session. On the session's stream, attributed to the
/// person.
///
/// Carries the status it was archived from, which the session keeps as
/// `archived_from` and an unarchive restores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionArchived {
    /// The session.
    pub session_id: SessionId,
    /// The status `ARCHIVED` overwrote.
    pub archived_from: crate::session::SessionStatus,
    /// Who archived it.
    pub archived_by: PrincipalId,
    /// The restore whose archive this is, which ends what the session held
    /// and learns nothing, its owed consolidation ending at that restore's
    /// checkpoint cut. Additive and absent when absent, so an archive recorded
    /// before this field existed reads back byte for byte; written by a
    /// restore's archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_id: Option<crate::ids::RestoreId>,
}

/// A person unarchived a session, restoring the status it was archived from.
/// On the session's stream, attributed to the person. Nothing the archive
/// ended is restarted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionUnarchived {
    /// The session.
    pub session_id: SessionId,
    /// The status restored.
    pub restored: crate::session::SessionStatus,
    /// Who unarchived it.
    pub unarchived_by: PrincipalId,
}

/// A person deleted a session and everything it held.
///
/// On the `SYSTEM` stream, since the session's own stream is among what was
/// removed. Says what the tombstone says and nothing more: the session's
/// identity, who deleted it, and the ledger positions removed, never what
/// stood at them.
///
/// The tombstone holds every run of positions removed, however many; this
/// event carries their count and the span they lie in always, and the runs
/// themselves only while they fit in one event: a long session interleaved with
/// others' can leave more runs than an event's payload bound admits. Built with
/// [`SessionDeleted::new`], which decides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionDeleted {
    /// The session.
    pub session_id: SessionId,
    /// Who deleted it.
    pub deleted_by: PrincipalId,
    /// How many runs of ledger positions were removed, the tombstone's
    /// count, whether or not they are carried here.
    pub range_count: u64,
    /// The first and last positions removed: every run lies within it.
    /// Absent only for a deletion that removed no position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<crate::checkpoint::GlobalSeqRange>,
    /// The runs removed, in ascending order, when there are at most
    /// [`SessionDeleted::MAX_INLINE_RANGES`]; absent beyond that, the
    /// tombstone holding them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<crate::checkpoint::GlobalSeqRange>>,
}

impl SessionDeleted {
    /// How many runs the event carries inline at most.
    ///
    /// **Provisional.** A run is at most 58 bytes of JSON, two 19-digit
    /// positions and their names (`global_seq` is a signed 64-bit integer in
    /// the store), so a thousand of them, with their separators, fill under
    /// 60 KB of the ledger's 64 KiB payload bound and leave room for the
    /// rest of the event. A count rather than a measured encoding, so whether
    /// the runs are carried depends on the deletion alone and never on how
    /// wide its numbers happen to be.
    pub const MAX_INLINE_RANGES: usize = 1_000;

    /// The event for a deletion of `session_id` by `deleted_by` that removed
    /// `removed`, which are in ascending order and do not overlap, as
    /// [`GlobalSeqRange::covering`](crate::checkpoint::GlobalSeqRange::covering)
    /// makes them.
    #[must_use]
    pub fn new(
        session_id: SessionId,
        deleted_by: PrincipalId,
        removed: &[crate::checkpoint::GlobalSeqRange],
    ) -> Self {
        Self {
            session_id,
            deleted_by,
            range_count: u64::try_from(removed.len()).unwrap_or(u64::MAX),
            span: crate::checkpoint::GlobalSeqRange::span(removed),
            removed: (removed.len() <= Self::MAX_INLINE_RANGES).then(|| removed.to_vec()),
        }
    }
}

/// A [`RuntimeCheckpoint`](crate::checkpoint::RuntimeCheckpoint) was written
/// at a session's quiescent point. On the session's stream.
///
/// Names the checkpoint and the artifact holding its task's state, and
/// carries no state itself. The cut is a cursor in the record; the event
/// carries its event identity only, as
/// `context.checkpoint.created` does, since a `global_seq` is not a value to
/// publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RuntimeCheckpointCreated {
    /// The checkpoint.
    pub checkpoint_id: crate::ids::CheckpointId,
    /// The session it checkpoints.
    pub session_id: SessionId,
    /// The last event at or before its cut.
    pub at_event_id: EventId,
    /// The root task's state at the cut, stored as an artifact, which the
    /// event declares so that the history retains it. Absent for a session with
    /// no root task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_state_artifact: Option<ArtifactId>,
}

/// A session's root agent asked its person a question. On the session's stream.
///
/// Carries the question's words and the choices offered: they are the
/// agent's words to the person, bounded and inline, as an answer is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PersonQuestionAsked {
    /// The question.
    pub question_id: crate::ids::PersonQuestionId,
    /// The root task it is for.
    pub task_id: TaskId,
    /// The agent that asked.
    pub agent_id: AgentId,
    /// What it asked.
    pub question: String,
    /// The answers it offered, which constrain nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    /// Which of the calls its answer made it is, from 0. Absent for one
    /// recorded before this was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<u32>,
}

/// The person answered a question. On the session's stream, attributed to the
/// person. The answer grants nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PersonQuestionAnswered {
    /// The question.
    pub question_id: crate::ids::PersonQuestionId,
    /// The person's words, or the host's where they declined.
    pub answer: String,
    /// Who answered it.
    pub answered_by: PrincipalId,
    /// The files they gave with it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<GivenFile>,
    /// Whether they said that they would rather not answer it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub declined: bool,
}

/// A question ended unanswered: its turn was cancelled, or its session
/// closed, archived or deleted. On the session's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PersonQuestionWithdrawn {
    /// The question.
    pub question_id: crate::ids::PersonQuestionId,
}

/// Compaction left a [`ContextCheckpoint`](crate::checkpoint::ContextCheckpoint)
/// in place of the history it paged out.
///
/// Names the checkpoint and carries no body: the body is an artifact, and its
/// words are read from the ledger when it is rendered. The covered cut is a
/// cursor in the record; the event carries its event identity only, since a
/// `global_seq` is not a value to publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextCheckpointCreated {
    /// The checkpoint.
    pub checkpoint_id: ContextCheckpointId,
    /// Its place in the session's checkpoints, from 1.
    pub sequence: u32,
    /// The last event it covers.
    pub covered_through_event_id: EventId,
    /// Its body.
    pub body_artifact_id: ArtifactId,
}

/// A model invocation began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceInvocationStarted {
    /// The invocation.
    pub invocation_id: InvocationId,
    /// The route used.
    pub route_decision_id: RouteDecisionId,
    /// What the model was given.
    pub context_manifest_id: ContextManifestId,
    /// 1 for a first attempt. An event written before the field existed reads
    /// back as a first attempt: added optional fields need no new version.
    #[serde(default = "crate::inference::first_attempt")]
    pub attempt_index: u32,
    /// The attempt this one retries, if it is a retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of_invocation_id: Option<InvocationId>,
    /// Why the retried attempt ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_reason: Option<crate::inference::RetryReason>,
    /// The most it was admitted to spend, as its record's `admitted` holds
    /// it: what its turn charges where what it was billed is not known.
    /// Additive, and absent on every start written before 2026-12-20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted: Option<crate::inference::AdmittedSpend>,
    /// The invocation whose answer this one goes on with, its provider having
    /// cut that off: the two answers are one, which this one gives whole.
    /// Additive, and absent on every other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues_invocation_id: Option<InvocationId>,
}

/// A model invocation finished.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceInvocationCompleted {
    /// The invocation.
    pub invocation_id: InvocationId,
    /// Why it stopped.
    pub finish_reason: FinishReason,
    /// Token and cost accounting.
    pub usage: Usage,
    /// How a structured value was produced, if one was.
    ///
    /// Absent when the invocation produced no structured output, which is the
    /// ordinary case. Recorded on the completion rather than left to be inferred
    /// from a capability claim later: a claim says what a deployment *can* do,
    /// and this says what happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output_mechanism: Option<StructuredOutputMechanism>,
    /// The class a `FAILED` invocation ended with, as its record's
    /// `error_class` holds it, so a client can tell a retried call by its class
    /// rather than see several completions. Additive, and absent for an
    /// invocation that did not fail and on every one written before the field
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<crate::inference::RetryReason>,
    /// How much of its turn's reasoning state the invocation carried, and
    /// how much of that its provider set aside, as its record's
    /// `reasoning_carried` holds it: counts, never the reasoning. Additive, and
    /// absent where it carried none and on every completion written before
    /// 2026-11-26.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_carried: Option<crate::inference::ReasoningCarriedCounts>,
    /// What is known of what the invocation was billed, as its record's
    /// `billing` holds it: an `AT_MOST` invocation is charged what its start
    /// says it was admitted. Additive, and absent on every completion written
    /// before 2026-12-20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing: Option<crate::inference::Billing>,
    /// Whether another invocation goes on with its answer, which its provider
    /// cut off, so that what it had written is no message yet. Additive, and
    /// absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub goes_on: bool,
}

/// The model asked for a tool.
///
/// A request is not an effect: the corresponding [`OperationStarted`] and
/// [`OperationCompleted`] are separate events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ToolCallRequested {
    /// The operation this request will become.
    pub operation_id: OperationId,
    /// Which tool was asked for.
    pub tool_name: String,
    /// The arguments, inline when small.
    pub arguments: ContentRef,
    /// Which of the calls its answer made it is, from 0. Absent for a call the
    /// model did not make itself, and for one recorded before this was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<u32>,
}

/// An effectful operation started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationStarted {
    /// The operation.
    pub operation_id: OperationId,
    /// What kind of effect it is.
    pub kind: String,
    /// How an interruption may be recovered.
    pub recovery_strategy: RecoveryStrategy,
}

/// An effectful operation was authorized, before it started.
///
/// The durable record of a successful authorization: which capabilities, and
/// which grants authorized them. Committed before `operation.started`, and
/// never for an operation that was refused. No event records an allowed check
/// that belongs to no operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationAuthorized {
    /// The operation.
    pub operation_id: OperationId,
    /// The capabilities it was authorized for.
    pub capabilities: Vec<Capability>,
    /// The grants that authorized them, in the same order.
    pub grant_ids: Vec<GrantId>,
}

/// An effectful operation finished successfully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationCompleted {
    /// The operation.
    pub operation_id: OperationId,
    /// A bounded description of what happened.
    pub observation: ContentRef,
    /// The files its result was sourced from, each with the hash its read
    /// observed, so a fragment built from it can be found stale later. Empty
    /// for a result not sourced from files, and for events written before this
    /// field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<crate::context::SourceFile>,
    /// The evidence authority its result carries, when it is weaker than a
    /// tool's direct observation: a Python execution's whose calls returned
    /// an MCP tool's answer, a child's result or a remote agent's words,
    /// the weakest of them. Absent for every other operation, whose result's
    /// authority its tool says, and for events written before this field
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_authority: Option<crate::authority::EvidenceAuthority>,
}

/// An effectful operation did not succeed.
///
/// Carries the resulting [`OperationStatus`] rather than assuming failure, so
/// that an ambiguous outcome is recorded as [`OperationStatus::Unknown`] instead
/// of being flattened into "failed".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationFailed {
    /// The operation.
    pub operation_id: OperationId,
    /// How it was left.
    pub status: OperationStatus,
    /// A bounded description of the failure.
    pub error: String,
}

/// A started operation is about to leave the host's hands: the outbox's mark.
///
/// A commit of its own, after `operation.started` and immediately before the
/// effect. An operation started and never marked was definitely never sent,
/// so a host that finds one at start settles it `CANCELLED`; one marked may
/// have reached its effect, and is settled by its strategy. A read or a
/// computation is never marked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationDispatched {
    /// The operation.
    pub operation_id: OperationId,
    /// For a `patch`, each file it will change, with its content's digest
    /// before and after, computed before any file is written, by which
    /// recovery settles a patch its host's death interrupted. Empty for every
    /// other operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<DispatchedFile>,
}

/// A file a dispatched `patch` will change.
///
/// A digest is absent where the file is: before, for a file the patch
/// creates, and after, for one it deletes or renames away. Digests are the
/// content hashes the filesystem capability reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DispatchedFile {
    /// The workspace-relative path.
    pub path: String,
    /// Its content's digest before the patch, absent if it did not exist.
    pub before: Option<String>,
    /// Its content's digest after, absent if it will not exist.
    pub after: Option<String>,
    /// The workspace-relative path the write reaches once the folder's
    /// links are followed, as the filesystem capability resolved it before
    /// writing the mark, which refuses a path that leaves the folder: the file
    /// a patch writes, so an instruction file's writers count a patch only when
    /// it wrote that file through any link. Absent on a mark written before
    /// this field existed, which is read under the coarse rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl DispatchedFile {
    /// Whether the patch whose mark names this file may have written the
    /// file at `path`, relative to the same folder: always when it names no
    /// target, as a mark written before targets were recorded does, or one for
    /// a file no one path names, and otherwise when its target is `path`.
    ///
    /// The two are compared component by component as
    /// [`names_may_coincide`] compares them, since on a folder whose filesystem
    /// folds case, ignores a name's trailing dots or keeps short names the
    /// target the capability resolved is spelled as the patch named it, not as
    /// the file is listed. Each widens what counts, so none lets a write
    /// through.
    #[must_use]
    pub fn may_have_written(&self, path: &str) -> bool {
        let Some(target) = &self.target else {
            return true;
        };
        let target: Vec<&str> = target.split('/').filter(|c| !c.is_empty()).collect();
        let path: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        target.len() == path.len()
            && target
                .iter()
                .zip(&path)
                .all(|(written, named)| names_may_coincide(written, named))
    }
}

/// Whether `written` and `named`, one path component each, may name one
/// entry of a folder on some filesystem a folder may sit on, failing toward
/// yes:
///
/// - equal once each is lowercased and stripped of trailing dots and
///   spaces, which vfat and exfat ignore in a name;
/// - either holds a character outside ASCII: a case-folding directory
///   (ext4's or tmpfs's `+F`) compares names after Unicode normalization
///   and full case folding, by which `ſ` is `s` though its lowercase is
///   itself, and this host carries no table of either, so any such name
///   may be any other;
/// - `written` has the form of an 8.3 short name, such as `AGENTS~1.MD`,
///   which stands for any name.
///
/// Every rule widens what counts as the same name; none narrows it.
#[must_use]
pub fn names_may_coincide(written: &str, named: &str) -> bool {
    let fold = |name: &str| name.trim_end_matches(['.', ' ']).to_lowercase();
    !written.is_ascii()
        || !named.is_ascii()
        || fold(written) == fold(named)
        || may_be_short_name(written.trim_end_matches(['.', ' ']))
}

/// Whether `name`, one path component, has the form of an 8.3 short name:
/// a base of at most eight characters ending in `~` and a number, then at
/// most a three-character extension.
fn may_be_short_name(name: &str) -> bool {
    let (base, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let Some((stem, number)) = base.rsplit_once('~') else {
        return false;
    };
    !stem.is_empty()
        && base.len() <= 8
        && extension.len() <= 3
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// An operation ended `CANCELLED`: its effect never happened.
///
/// Stopped before it was dispatched, by request or because its host stopped,
/// or settled so by recovery from evidence that it never ran. A cancellation
/// recorded before this event existed was written as `operation.failed` with a
/// status of `CANCELLED`, which is still read as one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationCancelled {
    /// The operation.
    pub operation_id: OperationId,
    /// Why, in the host's words.
    pub reason: String,
}

/// An operation ended `UNKNOWN`: the host cannot tell whether its effect
/// happened.
///
/// Not a failure and not a success, and never retried blindly; only a person
/// settles one, by `operation.resolved`. One recorded before this event
/// existed was written as `operation.failed` with a status of `UNKNOWN`, which
/// is still read as one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationUnknown {
    /// The operation.
    pub operation_id: OperationId,
    /// What left it uncertain, in the host's words.
    pub reason: String,
}

/// A person settled an `UNKNOWN` operation.
///
/// The person is the envelope's principal. The operation becomes `COMPLETED`
/// or `FAILED` as the resolution says, and keeps that it was `UNKNOWN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperationResolved {
    /// The operation.
    pub operation_id: OperationId,
    /// The person's answer.
    pub resolution: OperationResolution,
}

/// Durable task state changed.
///
/// One event carries every kind of execution-state change, so it has to say
/// which kind this was. [`TaskStateUpdated::changed`] is that answer, and *why*
/// it happened is the envelope's `causation_id` rather than a second field here.
///
/// Nothing in this payload can express a contract amendment: every name in
/// [`TaskStateField`] belongs to [`crate::task::TaskState`], and the contract
/// lives on [`crate::task::Task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskStateUpdated {
    /// The task.
    pub task_id: TaskId,
    /// Its new status.
    pub status: TaskStatus,
    /// The optimistic-concurrency version after the update.
    pub version: u64,
    /// Which coordination fields the update touched.
    pub changed: Vec<TaskStateField>,
}

/// The assistant produced a complete message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AssistantMessageCompleted {
    /// The message.
    pub content: ContentRef,
    /// Whether the provider cut the answer off at its output limit, so its
    /// text is kept as said and marked, and none of its tool calls ran.
    /// Additive and absent when false, as it is on every message recorded
    /// before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cut_off: bool,
    /// What cut it off. Additive: a message cut off before it was recorded was
    /// cut off at its output limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_by: Option<CutBy>,
    /// Where in the files it was shown it says it took things from, in the order it does.
    /// Additive: a message recorded before says none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<crate::citation::Citation>,
    /// The call it was written in, where its model gave it apart from that
    /// call's answer, as [`AssistantProgressRecorded`] is given, and it answers
    /// what its person had said to the turn: shown as it arrived, and kept as
    /// the message it is. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_of: Option<InvocationId>,
}

impl AssistantMessageCompleted {
    /// What cut the message off, where anything did.
    #[must_use]
    pub fn cut(&self) -> Option<CutBy> {
        self.cut_off
            .then(|| self.cut_by.unwrap_or(CutBy::OutputLimit))
    }
}

/// What cut a model's answer off before its end. A closed vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CutBy {
    /// It reached the most one answer may write.
    OutputLimit,
    /// It filled its model's window.
    ContextWindow,
    /// The connection to its provider was lost, or went quiet.
    CallFailed,
    /// Its person said something the turn was to hear at once.
    PersonSpoke,
}

impl CutBy {
    /// Every value, in order.
    pub const ALL: [Self; 4] = [
        Self::OutputLimit,
        Self::ContextWindow,
        Self::CallFailed,
        Self::PersonSpoke,
    ];
}

/// What the model wrote for the person as it worked, apart from its answer:
/// what it is about to do, or has found.
///
/// Shown with the conversation and no part of it: it takes no place among the
/// messages a later turn is shown, and nothing is learned from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AssistantProgressRecorded {
    /// The call it was written in.
    pub invocation_id: InvocationId,
    /// What it wrote.
    pub content: ContentRef,
}

/// A continuation cycle ended.
///
/// Carries both axes: the status is which lifecycle state the turn reached,
/// the outcome is why the loop stopped. A turn stopped by a resource ceiling
/// and a turn that simply failed share the first and differ in the second,
/// which is what keeps them distinguishable in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnCompleted {
    /// The turn.
    pub turn_id: TurnId,
    /// Which lifecycle state it reached. Always
    /// [`LoopOutcome::turn_status`] of [`TurnCompleted::outcome`].
    pub status: TurnStatus,
    /// Why the loop stopped.
    pub outcome: LoopOutcome,
    /// Why it ended, in the person's words, the attempts a failure in the
    /// provider made, and for a turn its host's stop or death interrupted
    /// that host's last sign of life. Additive and absent for a turn that
    /// completed, as on every turn recorded before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ending: Option<crate::session::TurnEnding>,
    /// What it used, summed over its invocations. Additive and absent on a
    /// turn recorded before this field existed, or whose usage could not be
    /// read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<crate::session::TurnUsage>,
}

impl TurnCompleted {
    /// A turn's end with neither an ending nor a usage, as every turn written
    /// before these fields existed records it.
    #[must_use]
    pub const fn plain(turn_id: TurnId, outcome: LoopOutcome) -> Self {
        Self {
            turn_id,
            status: outcome.turn_status(),
            outcome,
            ending: None,
            usage: None,
        }
    }

    /// Refuse a turn's end whose parts disagree: a status other than its
    /// outcome's, an ending for a turn that completed its work, attempts for an
    /// outcome other than `FAILED`, a host's last sign of life for one not
    /// `INTERRUPTED`, a bound for one not `BUDGET_EXHAUSTED`, or an ending or a
    /// usage that does not hold.
    ///
    /// A refusal and every stopped outcome may say why in words; only a turn
    /// that completed or completed its task has nothing to explain, so its
    /// ending is absent.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if self.status != self.outcome.turn_status() {
            return malformed("TurnCompleted.status", "a turn's status is its outcome's");
        }
        if let Some(ending) = &self.ending {
            if matches!(
                self.outcome,
                LoopOutcome::TurnComplete | LoopOutcome::TaskComplete
            ) {
                return malformed(
                    "TurnCompleted.ending",
                    "a turn that completed has no ending to explain",
                );
            }
            if !ending.attempts.is_empty() && self.outcome != LoopOutcome::Failed {
                return malformed(
                    "TurnCompleted.ending.attempts",
                    "attempts are named for a turn that failed in the provider",
                );
            }
            if ending.host_last_alive_at.is_some() && self.outcome != LoopOutcome::Interrupted {
                return malformed(
                    "TurnCompleted.ending.host_last_alive_at",
                    "a host's last sign of life is named for a turn it interrupted",
                );
            }
            if ending.bound.is_some() && self.outcome != LoopOutcome::BudgetExhausted {
                return malformed(
                    "TurnCompleted.ending.bound",
                    "a bound is named for a turn that reached one",
                );
            }
            ending.validate()?;
        }
        if let Some(usage) = &self.usage {
            usage.validate()?;
        }
        Ok(())
    }
}

// ── Authority ─────────────────────────────────────────────────
//
// The security events, each written in the same commit as the state it
// describes, and the broker's two decision events, `capability.denied` and
// `capability.approval_required`.
//
// Each payload spells its fields out rather than embedding the domain record.
// An embedded record would make every later change to `CapabilityGrant` or
// `PolicyRule` a silent change to a v1 event's schema, and event schemas are
// versioned independently of the records they describe. The `From`
// conversions are what keep the two from drifting in the other direction: an
// event and the row it commits with are built from one value.
//
// **Provisional stream placement.** Every event has one primary stream. A
// grant's events go on its own `CAPABILITY` stream, which
// `StreamRef::capability` already keys by grant. An approval's go on its
// task's stream, because an approval is part of that task's history. A policy
// rule has no stream kind of its own, so `policy.rule.created` goes on the
// host's `SYSTEM` stream, which is for events with no narrower subject, until
// one is chosen.

/// Host authority minted a grant.
///
/// Everything the grant says for itself at issuance. `created_at` is the
/// event's own `occurred_at`, and a new grant is `ACTIVE` with nothing
/// consumed, so none of the three is repeated here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantIssued {
    /// The grant.
    pub grant_id: GrantId,
    /// Whose authority it instantiates.
    pub principal_id: PrincipalId,
    /// Who may exercise it.
    pub subject: GrantSubject,
    /// What operation class it authorizes.
    pub capability: Capability,
    /// What it applies to.
    pub resource_scope: ResourceScope,
    /// How much it may be exercised.
    pub constraints: GrantConstraints,
    /// The rule, approval, or parent that authorized it.
    pub issued_by: GrantIssuer,
    /// Why it was issued. Audit only.
    pub reason: String,
    /// The grant it was attenuated from, if any.
    pub parent_grant_id: Option<GrantId>,
    /// How long it lasts.
    pub lifetime: GrantLifetime,
    /// Whether it may be passed on.
    pub delegation_policy: DelegationPolicy,
    /// When it lapses, for a time lease.
    pub expires_at: Option<Timestamp>,
    /// The operation a one-use grant is held for, if any. Absent when none, and
    /// on every grant issued before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_for_operation_id: Option<OperationId>,
}

impl From<&CapabilityGrant> for CapabilityGrantIssued {
    fn from(grant: &CapabilityGrant) -> Self {
        Self {
            grant_id: grant.id,
            principal_id: grant.principal_id,
            subject: grant.subject,
            capability: grant.capability.clone(),
            resource_scope: grant.resource_scope.clone(),
            constraints: grant.constraints,
            issued_by: grant.issued_by,
            reason: grant.reason.clone(),
            parent_grant_id: grant.parent_grant_id,
            lifetime: grant.lifetime,
            delegation_policy: grant.delegation_policy,
            expires_at: grant.expires_at,
            held_for_operation_id: grant.held_for_operation_id,
        }
    }
}

/// A one-use grant was spent.
///
/// Consumption is atomic with the use it pays for: the operation that spent it
/// is this event's causation, and nothing spends it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantConsumed {
    /// The grant.
    pub grant_id: GrantId,
}

/// A grant was withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantRevoked {
    /// The grant.
    pub grant_id: GrantId,
    /// Why, in the revoker's words. Audit only.
    ///
    /// Free text rather than a vocabulary: the causes of revocation are an
    /// open list, and a closed enum written here would be this payload
    /// deciding what has not been decided.
    pub reason: String,
}

/// A grant's time passed, and the grant sweep marked it `EXPIRED`.
///
/// The check at use refused it already; this makes the ledger say so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantExpired {
    /// The grant.
    pub grant_id: GrantId,
}

/// A grant's bound ended, and the grant sweep marked it `INVALID`.
///
/// A grant whose task has ended, whose operation is settled, or whose parent
/// is no longer active. Persisted grants are not trusted merely because they
/// existed before a crash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantInvalidated {
    /// The grant.
    pub grant_id: GrantId,
    /// Why, in the sweep's words. Audit only, as a revocation's is.
    pub reason: String,
}

/// A one-use grant held for none was held for an operation, by the broker's
/// conditional update as the operation's request used it: it is that
/// operation's to spend, and answers no other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantHeld {
    /// The grant.
    pub grant_id: GrantId,
    /// The operation it is now held for.
    pub operation_id: OperationId,
}

/// Recovery released a one-use grant from the call its host's death left
/// unsent, which it settled `CANCELLED`: it is held for none and stays
/// `ACTIVE`, for the equivalent request of the turn that continues the task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrantReleased {
    /// The grant.
    pub grant_id: GrantId,
    /// The operation it was held for.
    pub operation_id: OperationId,
}

/// A host's recovery at start began.
///
/// A daemon writes it at every start, once its store is open; an embedded
/// command only when its recovery finds something to change. Every change
/// recovery makes is caused by it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RecoveryStarted {
    /// The last sign of life of the host whose death this recovery settles:
    /// the later of the heartbeat its `host.lock` record held and the latest
    /// event before this one. Additive: absent where no turn was left running,
    /// and on every recovery written before this field existed, which reads
    /// back with its own bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_host_last_alive_at: Option<Timestamp>,
}

/// A host's recovery at start finished, before the host accepted work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RecoveryCompleted {
    /// What it did, by kind.
    pub counts: RecoveryCounts,
}

/// What a host's recovery did, counted by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RecoveryCounts {
    /// Publish journals completed.
    pub journals_completed: u32,
    /// Publish journals rolled back.
    pub journals_rolled_back: u32,
    /// Views found gone or corrupt and ended.
    pub views_ended: u32,
    /// Processes and kernels found running and ended lost.
    pub processes_lost: u32,
    /// Runtime plugins' runs found live and stopped. Absent from a record
    /// written before plugins ran.
    #[serde(default)]
    pub plugin_runs_stopped: u32,
    /// Route leases ended.
    pub leases_ended: u32,
    /// Memory records a curation implied and a stopped host left unwritten.
    pub memory_records_written: u32,
    /// Children ended lost.
    pub children_lost: u32,
    /// Agent programs' tasks found at work and paused, or ended where they
    /// could not be taken up. Absent from a record written before programs ran.
    #[serde(default)]
    pub program_tasks_stopped: u32,
    /// Turns found running and ended `INTERRUPTED`.
    pub turns_interrupted: u32,
    /// Operations settled `COMPLETED`.
    pub operations_completed: u32,
    /// Operations settled `FAILED`.
    pub operations_failed: u32,
    /// Operations settled `CANCELLED`.
    pub operations_cancelled: u32,
    /// Operations settled `UNKNOWN`.
    pub operations_unknown: u32,
    /// Inference invocations found started and ended `UNKNOWN`.
    pub invocations_unknown: u32,
    /// Grants marked `EXPIRED`.
    pub grants_expired: u32,
    /// Grants marked `INVALID`.
    pub grants_invalidated: u32,
    /// Approvals expired.
    pub approvals_expired: u32,
}

/// The broker answered `DENIED`.
///
/// **Provisional stream placement**, on the task's stream: a refusal mints no
/// grant, so there is no capability stream to put it on, and it is part of the
/// history of the work that asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityDenied {
    /// The agent that asked.
    pub agent_id: AgentId,
    /// The task it asked for.
    pub task_id: TaskId,
    /// What it asked for.
    pub capability: Capability,
    /// What it would have applied to.
    pub resource_scope: ResourceScope,
    /// Why.
    pub reason: DenialReason,
    /// The operation this refused, when the request belonged to one. The
    /// envelope's causation is the event that requested it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
}

/// The broker answered `APPROVAL_REQUIRED`.
///
/// The broker reporting that a check cannot be satisfied without escalation.
/// Not `approval.requested`, which is the approval subsystem raising the
/// question to a principal; the two are one layer apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityApprovalRequired {
    /// The agent that asked.
    pub agent_id: AgentId,
    /// The task it asked for.
    pub task_id: TaskId,
    /// What it asked for.
    pub capability: Capability,
    /// What it would apply to.
    pub resource_scope: ResourceScope,
    /// The requirement left unanswered: the rule that asks.
    pub rule_id: PolicyRuleId,
    /// The operation this held back, when the request belonged to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
}

/// A policy rule came into force.
///
/// Approval events link to what they produced: a rule created by an
/// `ALLOWED_POLICY` resolution is caused by that approval's `approval.granted`,
/// and the envelope's `causation_id` is the link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PolicyRuleCreated {
    /// The rule.
    pub rule_id: PolicyRuleId,
    /// Which instance it binds to.
    pub scope: PolicyScope,
    /// What it does when it matches.
    pub effect: PolicyEffect,
    /// What it applies to.
    pub matcher: PolicyMatcher,
    /// How a grant minted under it is narrowed.
    pub constraints: GrantConstraints,
    /// Which authority layer it speaks with.
    pub source: PolicyLayer,
    /// Its order within that layer.
    pub priority: i32,
    /// Whether its origin was trusted when it was loaded.
    pub trusted: bool,
    /// The approval that created it, if one did.
    ///
    /// Defaults to absent when read, so a `policy.rule.created` written before
    /// the field existed still decodes as what it was: a rule no approval
    /// created. An added optional field is the one schema change that needs no
    /// new version and no upcaster.
    #[serde(default)]
    pub approved_by: Option<ApprovalRequestId>,
    /// The policy file it was read from, if it was. Absent when read from an
    /// event written before the field existed, which is what such a rule was:
    /// one no file provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

impl From<&PolicyRule> for PolicyRuleCreated {
    fn from(rule: &PolicyRule) -> Self {
        Self {
            rule_id: rule.id,
            scope: rule.scope,
            effect: rule.effect,
            matcher: rule.matcher.clone(),
            constraints: rule.constraints,
            source: rule.source,
            priority: rule.priority,
            trusted: rule.trusted,
            approved_by: rule.approved_by,
            provenance: rule.provenance.clone(),
        }
    }
}

/// A principal was asked to decide.
///
/// Everything a decider is shown. A new request is `PENDING` with no
/// resolution, and `created_at` is the event's `occurred_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalRequested {
    /// The request.
    pub approval_id: ApprovalRequestId,
    /// Whose authority is being asked for.
    pub principal_id: PrincipalId,
    /// The agent that needs it.
    pub requesting_agent_id: AgentId,
    /// The task it is for.
    pub task_id: TaskId,
    /// The operation that stalled, if any.
    pub operation_id: Option<OperationId>,
    /// The capability asked for.
    pub capability: Capability,
    /// What it would apply to.
    pub resource_scope: ResourceScope,
    /// Why it is asked for.
    pub reason: String,
    /// How much is at stake.
    pub risk: ApprovalRisk,
    /// When it stops being answerable. Absent on a request raised before the
    /// field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// The integration or executable skill whose call asked. Absent for every
    /// other request, and on one raised before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<crate::ids::ExtensionId>,
    /// The taint it is asked for: the task read private data, and this is
    /// an open-world send its person is asked about whatever a standing
    /// answer or a policy file's `ALLOW` says. Absent for every other request,
    /// and on one raised before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<crate::task::TaintKind>,
    /// What its call would change of a file, for a question about a patch. Absent for every other request, and
    /// on one raised before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Box<crate::capability::AskedChange>>,
}

impl From<&ApprovalRequest> for ApprovalRequested {
    fn from(request: &ApprovalRequest) -> Self {
        Self {
            approval_id: request.id,
            principal_id: request.principal_id,
            requesting_agent_id: request.requesting_agent_id,
            task_id: request.task_id,
            operation_id: request.operation_id,
            capability: request.capability.clone(),
            resource_scope: request.resource_scope.clone(),
            reason: request.reason.clone(),
            risk: request.risk,
            expires_at: request.expires_at,
            extension_id: request.extension_id,
            taint: request.taint,
            change: request.change.clone(),
        }
    }
}

/// A decider allowed a request.
///
/// `resolution` is one of the four allowing resolutions and says what was
/// minted. The grant it produced names this approval as its issuer
/// ([`GrantIssuer::Approval`]), and a rule it produced is caused by this
/// event; between them they link the approval to what it produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalGranted {
    /// The request.
    pub approval_id: ApprovalRequestId,
    /// What was chosen. Never [`ApprovalResolution::Denied`], which is
    /// [`ApprovalDenied`].
    pub resolution: ApprovalResolution,
    /// Who answered. Absent on an answer recorded before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<PrincipalId>,
    /// The client that gave the answer, by the name it gave at connection. Says
    /// where an answer came from and authorizes nothing. Absent on an answer
    /// given before the field existed, and on one given by no client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_via: Option<String>,
}

/// A decider refused a request.
///
/// Not an expiry and not a cancellation. Those are different facts and neither
/// is this event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalDenied {
    /// The request.
    pub approval_id: ApprovalRequestId,
    /// Who answered, as for [`ApprovalGranted::resolved_by`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<PrincipalId>,
    /// The client that gave the answer, as for
    /// [`ApprovalGranted::resolved_via`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_via: Option<String>,
}

/// Nobody answered a request in time.
///
/// Not a denial. The request carries no resolution and never acquires one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalExpired {
    /// The request.
    pub approval_id: ApprovalRequestId,
}

/// A request was withdrawn before anyone answered, normally because its task
/// ended.
///
/// Not a denial, for the reason [`ApprovalExpired`] gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalCancelled {
    /// The request.
    pub approval_id: ApprovalRequestId,
}

/// A client put a pending request in front of its person.
///
/// The client's own account of presenting it, recorded as it gave it: it
/// changes nothing about the request, which stays pending until it is
/// answered, and authorizes nothing. A request presented by several clients,
/// or again, is presented each time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalPresented {
    /// The request.
    pub approval_id: ApprovalRequestId,
    /// The client that presented it, by the name it gave at connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presented_via: Option<String>,
}

// ── Workspace trust ───────────────────────────────────────────
//
// Two events, one per act: granting creates a record and revoking stamps
// `revoked_at` on one.
//
// **Provisional stream placement.** Trust is granted to a repository, which
// has no stream kind, and it outlives every workspace view, so neither the
// `WORKSPACE` stream nor any session's fits. Both events go on the host's
// `SYSTEM` stream until a trust stream is decided.

/// A principal trusted a repository.
///
/// Trust lets the repository's configuration take part in authorization
/// within higher-level ceilings. It grants no authority by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceTrustGranted {
    /// The record.
    pub trust_id: WorkspaceTrustId,
    /// What is trusted.
    pub subject: WorkspaceTrustSubject,
    /// Who trusted it.
    pub granted_by: PrincipalId,
}

impl From<&WorkspaceTrust> for WorkspaceTrustGranted {
    fn from(trust: &WorkspaceTrust) -> Self {
        Self {
            trust_id: trust.id,
            subject: trust.subject.clone(),
            granted_by: trust.granted_by,
        }
    }
}

/// Trust in a repository was withdrawn.
///
/// The record is kept with `revoked_at` set, not deleted: who trusted what and
/// when is the audit question it exists to answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceTrustRevoked {
    /// The record.
    pub trust_id: WorkspaceTrustId,
}

/// A registered process launched inside its sandbox.
///
/// Registers the `Process` at `RUNNING` and its `Sandbox` at `ACTIVE`, in the
/// same commit. On the stream of the operation that ran it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProcessStarted {
    /// The process.
    pub process_id: ProcessId,
    /// The sandbox confining it.
    pub sandbox_id: SandboxId,
    /// The mechanism that enforces the sandbox.
    pub backend: SandboxBackendKind,
    /// The digest of the sandbox's spec, which the `sandboxes` row holds whole.
    pub spec_digest: ContentDigest,
    /// What was run.
    pub command: CommandLine,
    /// How durable it is. `ATTACHED` for every `exec`.
    pub lifecycle_class: ProcessLifecycleClass,
    /// The operation that ran it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The syscall filter its launch applies, the `Process`'s
    /// `applied_syscall_filter`. Absent means none, as on every launch recorded
    /// before the host applied a filter; additive, so an event written before
    /// this field existed decodes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_syscall_filter: Option<SyscallFilter>,
}

/// A registered process reached a terminal status.
///
/// Ends the sandbox in the same commit. A kill is recorded here, as
/// `CANCELLED`, and has no event of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProcessEnded {
    /// The process.
    pub process_id: ProcessId,
    /// `EXITED`, `FAILED` or `CANCELLED`.
    pub status: ProcessStatus,
    /// The exit code, when it exited on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Captured stdout, when it was large enough to become an artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_artifact_id: Option<ArtifactId>,
    /// Captured stderr, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_artifact_id: Option<ArtifactId>,
    /// Which cgroup limit it reached, if any: `MEMORY` on a `FAILED` ending,
    /// `TASKS` on any. Absent when none was, and on every ending recorded
    /// before sandboxes had a cgroup; additive, so an event written before
    /// this field existed decodes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_reached: Option<LimitReached>,
    /// Whether the person whose session it is stopped it. Absent where nobody
    /// of theirs did, and on every ending recorded before they could.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_person: bool,
}

/// The host refused to launch a process it could not confine.
///
/// Fails closed and registers no process. An agent's refusal is on the
/// task's stream, like `capability.denied`, and caused by the event that
/// requested the operation it refused. A runtime plugin's run, which has no
/// agent or task, is refused on its extension's stream, as the run's own events
/// are, naming the extension and, for a run already recorded, the run. Exactly
/// one of the two subjects is named: an agent and its task, or an extension.
/// The backend's own diagnostic is not recorded, because it can name host
/// paths; it goes to the host's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SandboxDenied {
    /// The agent whose process was refused. Absent for a runtime plugin's
    /// run; present on every refusal recorded before a plugin's run could be
    /// refused, so the change is additive and an older event decodes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
    /// The task it was working on. Absent for a runtime plugin's run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// The mechanism that could not enforce it.
    pub backend: SandboxBackendKind,
    /// Why.
    pub reason: SandboxDenialReason,
    /// The digest of the spec that could not be enforced, when one was derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_digest: Option<ContentDigest>,
    /// The operation it refused, when the launch belonged to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The extension whose runtime plugin's run was refused. Absent for an
    /// agent's process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<crate::ids::ExtensionId>,
    /// The plugin's run, when it was already recorded: a relaunch of a run
    /// whose earlier process ended. A new run refused before its record
    /// commits has none to name, so it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_instance_id: Option<crate::ids::PluginInstanceId>,
}

impl SandboxDenied {
    /// Whether it names exactly one subject: an agent with its task and no
    /// extension, or an extension with neither.
    #[must_use]
    pub const fn names_one_subject(&self) -> bool {
        match (self.agent_id, self.task_id, self.extension_id) {
            (Some(_), Some(_), None) => self.plugin_instance_id.is_none(),
            (None, None, Some(_)) => self.operation_id.is_none(),
            _ => false,
        }
    }
}

// ── Sandbox completion ──────────────────────────────────────
//
// A protected path a process created, the connections a process's egress
// gateway refused and carried, and a credential's value a process asked for.
// Each is withheld from clients, as `sandbox.denied` is.

/// A protected path one process created without authority, found when the
/// host walked its workspace afterwards. Display form `ProtectedPathAttempt`.
///
/// Each one found was quarantined, moved into the host's data directory
/// under the process that made it; nothing is deleted. The quarantine's place
/// is derived from the process and the path, so no host path is recorded. On
/// the stream of the operation that ran the process, or its task's, as
/// `process.ended` is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProtectedPathAttempt {
    /// The process that created them.
    pub process_id: ProcessId,
    /// The workspace they were created in.
    pub workspace_id: WorkspaceId,
    /// The operation that ran the process, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The first [`ProtectedPathAttempt::LISTED_PATHS`] found, in the order
    /// the walk found them.
    pub paths: Vec<ProtectedPathFound>,
    /// How many were found in all.
    pub count: u32,
    /// The first [`ProtectedPathAttempt::LISTED_PATHS`] directories the walk
    /// found its owner could not read or search, which a process had made
    /// so to hide what they hold from the walk, and to which the host gave
    /// back its owner's read and search (`u+rx`) to look inside, `.` for the
    /// workspace's root (**Provisional**). Nothing else of their modes is
    /// changed. Empty, and absent from the record, when there were none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modes_restored: Vec<String>,
    /// Whether the walk could not look through the whole workspace, or left
    /// a protected path in place: the folder is not known to hold no other,
    /// and a later walk looks again (**Provisional**). False, and absent from
    /// the record, for a walk that looked everywhere, and on every one recorded
    /// before this field existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

/// An agent proposed a change of its person's settings.
///
/// It names the settings by their keys and none of their values: what would
/// change, the agent's reason and what its person is shown are `change_ref`'s.
/// Nothing is changed by it, and no authority given. On the session's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingProposed {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// The agent that proposed it.
    pub agent_id: AgentId,
    /// The settings it is of.
    pub keys: Vec<String>,
    /// How far it reaches.
    pub reach: crate::setting::SettingReach,
    /// What applying it takes.
    pub needs: crate::setting::SettingNeeds,
    /// The change, kept on this host.
    pub change_ref: ArtifactId,
    /// The digest of what its person is shown.
    pub shown: ContentDigest,
}

/// One file written as a proposal was applied or undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingFileWritten {
    /// The file, beneath its person's configuration.
    pub name: String,
    /// The digest of what it said before; absent where there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ContentDigest>,
    /// The digest of what it says; absent where there is none any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<ContentDigest>,
}

/// A proposed change's files are about to be written, applying or undoing it:
/// recorded before the first of them is, so that a host that dies in between
/// leaves what the next start finishes or puts back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingBegun {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// Which of the two.
    pub doing: crate::setting::SettingDoing,
    /// What is to be written, kept on this host.
    pub plan_ref: ArtifactId,
}

/// Nothing of what a `setting.begun` was of is written: it could not be, or what
/// a host that died had written was put back. The proposal is as it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingStopped {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// Which of the two.
    pub doing: crate::setting::SettingDoing,
}

/// Its person applied a proposed change, by a yes to it or by a command they
/// typed. Never recorded for anybody else's word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingApplied {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// The settings it is of.
    pub keys: Vec<String>,
    /// How they applied it.
    pub by: crate::setting::SettingAct,
    /// The client they did it from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The files written; none for a change of the session alone.
    pub files: Vec<SettingFileWritten>,
    /// What undoes it, kept on this host.
    pub undo_ref: ArtifactId,
    /// Whether the host goes by it from the next turn on.
    pub taken_up: bool,
}

/// A deployment that an applied proposal made, or whose address or sign-in it changed, was asked
/// something at its person's word, to see that it answers. Why one did not is told to them alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingChecked {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// The deployment, by its name.
    pub deployment: String,
    /// Whether it answered.
    pub answered: bool,
}

/// Its person undid a change they had applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingUndone {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// The settings put back.
    pub keys: Vec<String>,
    /// The client they did it from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The files written.
    pub files: Vec<SettingFileWritten>,
    /// Whether the host goes by it from the next turn on.
    pub taken_up: bool,
}

/// A proposed change will not be applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingDismissed {
    /// The proposal.
    pub proposal_id: SettingProposalId,
    /// What its person calls it by.
    pub number: u32,
    /// Why.
    pub why: crate::setting::SettingDismissal,
}

/// A path one of a sandbox's covers lies over was replaced while its process
/// ran, or a secret came where there was none, and what became of it. On the
/// stream of the operation that ran the process, or its task's, as
/// `process.ended` is.
///
/// A cover is what hides a secret in a folder the sandbox is shown, or holds
/// read-only what no process may change. Nothing of what any file holds is
/// recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SandboxCoverChanged {
    /// The process.
    pub process_id: ProcessId,
    /// The operation that ran it, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// What it runs, as a person is told it: at most [`Self::COMMAND_CHARS`]
    /// characters.
    pub command: String,
    /// What became of the paths.
    pub outcome: CoverOutcome,
    /// The first [`Self::LISTED_PATHS`] of them; none where the sandbox was
    /// ended before they could be told.
    pub covers: Vec<CoverChange>,
    /// How many there were in all.
    pub count: u32,
    /// How long the process ran on, from when the host was told to when it was
    /// paused, in microseconds: at least so long could it have reached them.
    pub exposed_micros: u64,
    /// How long it was paused, in microseconds.
    pub paused_micros: u64,
    /// Why its sandbox was ended, where it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The folder what was set aside is kept in, for its person to move it back
    /// from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_in: Option<String>,
}

/// One path a cover lies over, or would have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CoverChange {
    /// The path: relative to the workspace's root in the workspace, and from
    /// `~` or whole in a toolchain folder.
    pub path: String,
    /// What the cover is for.
    pub kind: CoverKind,
}

impl SandboxCoverChanged {
    /// How many paths are named. **Provisional**: a branch switched may replace
    /// any number.
    pub const LISTED_PATHS: usize = 20;

    /// The most characters of a command named. **Provisional**: a line of a
    /// terminal.
    pub const COMMAND_CHARS: usize = 80;

    /// The most characters of a reason kept. **Provisional.**
    pub const REASON_CHARS: usize = 400;

    /// The same, its paths, its command and its reason kept to their bounds.
    #[must_use]
    pub fn bounded(mut self) -> Self {
        let cut = |text: &str, most: usize| {
            if text.chars().count() <= most {
                text.to_owned()
            } else {
                let kept: String = text.chars().take(most - 1).collect();
                format!("{kept}…")
            }
        };
        self.count = u32::try_from(self.covers.len()).unwrap_or(u32::MAX);
        self.covers.truncate(Self::LISTED_PATHS);
        for cover in &mut self.covers {
            cover.path = listed_path(&cover.path);
        }
        self.command = cut(self.command.trim(), Self::COMMAND_CHARS);
        self.reason = self.reason.map(|why| cut(&why, Self::REASON_CHARS));
        self
    }

    /// What the person is told of it, and the agent where its process was
    /// ended: one wording for every client.
    #[must_use]
    pub fn words(&self) -> String {
        let command = format!("`{}`", crate::text::reveal(&self.command));
        if self.outcome == CoverOutcome::Ended {
            let why = self.reason.as_deref().map_or_else(
                || "what hides your secrets from it could not be put back".to_owned(),
                |why| crate::text::reveal(why).into_owned(),
            );
            return format!("{command} was ended: {why}");
        }
        let mut said = Vec::new();
        for kind in [
            CoverKind::Secret,
            CoverKind::Credential,
            CoverKind::ReadOnly,
            CoverKind::Channel,
            CoverKind::Program,
        ] {
            let of: Vec<&str> = (self.covers.iter())
                .filter(|cover| cover.kind == kind)
                .map(|cover| cover.path.as_str())
                .collect();
            if of.is_empty() {
                continue;
            }
            let several = of.len() > 1;
            let (was, is, it) = if several {
                ("were", "are", "them")
            } else {
                ("was", "is", "it")
            };
            let they = if several { "they" } else { "it" };
            let named = named(&of);
            if self.outcome == CoverOutcome::SetAside {
                let from = self.kept_in.as_deref().map_or_else(String::new, |folder| {
                    format!(": move {it} back from {}", crate::text::reveal(folder))
                });
                said.push(format!(
                    "{named} {was} replaced while {command} was running, which has ended. oath \
                     cannot tell whether you or the program put {it} there, so {they} {was} set \
                     aside. Nothing was deleted; if {they} {is} yours{from}"
                ));
                continue;
            }
            said.push(match (self.outcome, kind) {
                (CoverOutcome::NoLongerThere, _) => format!(
                    "{named} {was} replaced while {command} was running, and {is} there no \
                     longer. It may have read {it}, or taken {it} to where it can"
                ),
                (CoverOutcome::MayBeOpen, _) => format!(
                    "{command} may still have {named} open from the moment {they} {was} \
                     replaced, and read what you save there until it ends"
                ),
                (CoverOutcome::Hidden, CoverKind::ReadOnly) => format!(
                    "{named} {is} another name of a file no program may change, and {command} \
                     cannot change it by that name either"
                ),
                (CoverOutcome::Hidden, CoverKind::Credential) => format!(
                    "a password was put in {named} while {command} was running. It cannot read \
                     it now, and may have before it was hidden"
                ),
                (CoverOutcome::Hidden, _) => format!(
                    "{named} {was} made while {command} was running. It cannot read {it} now, \
                     and may have before {they} {was} hidden"
                ),
                (CoverOutcome::LeftReadable, _) => format!(
                    "{named} {was} made while {command} was running, which can read {it} until \
                     it ends"
                ),
                (_, CoverKind::Secret) => format!(
                    "{named} {was} replaced while {command} was running. It cannot read {it} \
                     now, and may have before {they} {was} hidden again"
                ),
                (_, CoverKind::Credential) => format!(
                    "{named} {was} replaced while {command} was running. It cannot read the \
                     password in {it} now, and may have before {they} {was} hidden again"
                ),
                (_, CoverKind::ReadOnly) => format!(
                    "{named} {was} replaced while {command} was running, which still cannot \
                     change {it}"
                ),
                (_, CoverKind::Channel) => format!(
                    "{named} {was} replaced while {command} was running, and {is} out of its \
                     reach again"
                ),
                (_, CoverKind::Program) => format!(
                    "{named} {was} replaced while {command} was running, which goes on with \
                     what was approved until it is started again"
                ),
            });
        }
        let unlisted = usize::try_from(self.count)
            .unwrap_or(usize::MAX)
            .saturating_sub(self.covers.len());
        if unlisted > 0 {
            said.push(format!("and {unlisted} more paths alike"));
        }
        said.join("; ")
    }
}

/// Paths as a sentence names them: the first three, and how many more.
fn named(paths: &[&str]) -> String {
    const SHOWN: usize = 3;
    let mut named: Vec<String> = paths
        .iter()
        .take(SHOWN)
        .map(|path| format!("`{}`", crate::text::reveal(path)))
        .collect();
    if paths.len() > SHOWN {
        named.push(format!("{} more", paths.len() - SHOWN));
    }
    match named.pop() {
        Some(last) if !named.is_empty() => format!("{} and {last}", named.join(", ")),
        Some(only) => only,
        None => String::new(),
    }
}

/// One protected path a process created, relative to its workspace's root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProtectedPathFound {
    /// The path, relative to the workspace's root, `/`-separated.
    pub path: String,
    /// What made it protected.
    pub kind: ProtectedPathKind,
    /// What the host did with it.
    pub outcome: QuarantineOutcome,
}

impl ProtectedPathAttempt {
    /// How many paths are named.
    ///
    /// **Provisional**, as [`ChangeSetConflicted::LISTED_PATHS`] is: a
    /// process can create more protected paths than an event may be large;
    /// sixty-four shows a person what happened, and `count` says how many there
    /// were.
    pub const LISTED_PATHS: usize = 64;

    /// The most characters of one path a listing keeps: its first
    /// [`Self::PATH_HEAD_CHARS`] and its last, joined by `…`.
    ///
    /// **Provisional**, as [`KernelSnapshotCreated::NAME_CHARS`] is: a process
    /// chooses how deep it nests what it makes, and nothing else bounds a
    /// path's length. The end is kept, since it names what was found (`.git`,
    /// `.oath`).
    pub const PATH_CHARS: usize = 256;

    /// How many of a shortened path's first characters are kept.
    pub const PATH_HEAD_CHARS: usize = 64;

    /// The most bytes the listed paths take as recorded, and, apart, the
    /// most the listed directories do; a path that would pass it is not
    /// listed, though `count` counts it.
    ///
    /// **Provisional**: two such lists and the record's other fields stay well
    /// within the store's bound on one event's payload (64 KiB), whatever a
    /// process names its paths, so the record is never refused for its size.
    pub const LISTED_BYTES: usize = 24 * 1024;

    /// An attempt naming at most [`Self::LISTED_PATHS`] of `found`, each
    /// path kept to [`Self::PATH_CHARS`] and all of them to
    /// [`Self::LISTED_BYTES`].
    #[must_use]
    pub fn new(
        process_id: ProcessId,
        workspace_id: WorkspaceId,
        operation_id: Option<OperationId>,
        found: &[ProtectedPathFound],
    ) -> Self {
        let mut budget = Self::LISTED_BYTES;
        let paths = found
            .iter()
            .take(Self::LISTED_PATHS)
            .map(|found| ProtectedPathFound {
                path: listed_path(&found.path),
                kind: found.kind,
                outcome: found.outcome,
            })
            .take_while(|found| within_budget(&found.path, &mut budget))
            .collect();
        Self {
            process_id,
            workspace_id,
            operation_id,
            paths,
            count: u32::try_from(found.len()).unwrap_or(u32::MAX),
            modes_restored: Vec::new(),
            incomplete: false,
        }
    }

    /// The same, naming at most [`Self::LISTED_PATHS`] of the directories
    /// whose owner's read and search the walk gave back, `restored`, each
    /// kept as a path is and all of them to [`Self::LISTED_BYTES`].
    #[must_use]
    pub fn with_modes_restored(mut self, restored: &[String]) -> Self {
        let mut budget = Self::LISTED_BYTES;
        self.modes_restored = restored
            .iter()
            .take(Self::LISTED_PATHS)
            .map(|path| listed_path(path))
            .take_while(|path| within_budget(path, &mut budget))
            .collect();
        self
    }

    /// The same, saying whether the walk could not look everywhere.
    #[must_use]
    pub const fn with_incomplete(mut self, incomplete: bool) -> Self {
        self.incomplete = incomplete;
        self
    }
}

/// A path as an attempt lists it: at most
/// [`ProtectedPathAttempt::PATH_CHARS`] characters, its start and its end
/// kept around `…`.
fn listed_path(path: &str) -> String {
    let chars = path.chars().count();
    if chars <= ProtectedPathAttempt::PATH_CHARS {
        return path.to_owned();
    }
    let head = ProtectedPathAttempt::PATH_HEAD_CHARS;
    let tail = ProtectedPathAttempt::PATH_CHARS - head - 1;
    let start: String = path.chars().take(head).collect();
    let end: String = path.chars().skip(chars - tail).collect();
    format!("{start}…{end}")
}

/// Whether `text`, as the record encodes it, still fits `budget`, taking it
/// from the budget when it does.
fn within_budget(text: &str, budget: &mut usize) -> bool {
    // Its quotes, its escapes and the separator after it, as encoded.
    let encoded = serde_json::to_string(text).map_or(usize::MAX, |e| e.len() + 1);
    match budget.checked_sub(encoded) {
        Some(left) => {
            *budget = left;
            true
        }
        None => false,
    }
}

/// The egress gateway refused a process's connection. Display form
/// `EgressDenied`.
///
/// Recorded for the first refusal of a destination by a process, with
/// `refusals` 1; the refusals of that destination after it are counted and,
/// when there were any, recorded once more when the process ends, with
/// their number, so a retrying tool cannot flood the ledger (**Provisional**,
/// reading "the first per destination per process with a count of the rest"). A
/// destination is its host, port and reason: once a process has refused
/// `MAX_REFUSED_DESTINATIONS` of them (64, **Provisional**), a refusal of a new
/// one is counted with every other such one for its reason under host empty and
/// port 0, the destination an unreadable request is recorded as, so the two are
/// not told apart here. Never a request's body or headers. On the stream of the
/// operation that ran the process, or its task's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EgressDenied {
    /// The process refused.
    pub process_id: ProcessId,
    /// The operation that ran it, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The host the process asked for, a name or a literal address, as it
    /// asked but with each stand-in in it replaced by the marker
    /// `[secret redacted]` (a host still holding one in another form is
    /// replaced whole by it), so it can hold text that is no host name; cut
    /// to [`crate::egress::MAX_HOST_NAME_BYTES`] bytes. Empty when no
    /// request could be read, or for the refusals counted past the bound.
    pub host: String,
    /// The port it asked for, or 0 where `host` is empty.
    pub port: u16,
    /// The address refused, for `ADDRESS_REFUSED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<std::net::IpAddr>,
    /// Why.
    pub reason: crate::egress::EgressDenialReason,
    /// How many refusals of this destination this event accounts for.
    pub refusals: u32,
}

/// What one process sent to and received from one destination through its
/// egress gateway, recorded when the process ends. Display form `EgressUsed`.
///
/// One per destination the process reached. Never a body. On the stream of
/// the operation that ran the process, or its task's, before its
/// `process.ended`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EgressUsed {
    /// The process.
    pub process_id: ProcessId,
    /// The operation that ran it, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The host it asked for, a name or a literal address, as it asked.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The connections it made there.
    pub connections: u32,
    /// The bytes it sent there.
    pub bytes_sent: u64,
    /// The bytes it received from there.
    pub bytes_received: u64,
    /// When its first connection there opened.
    pub first_at: Timestamp,
    /// When its last connection there closed.
    pub last_at: Timestamp,
    /// The binding a stand-in was swapped for there, when one was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<crate::ids::CredentialBindingId>,
}

/// A process asked for a credential's value, recorded before the decision.
/// Display form `SecretRevealRequested`.
///
/// Names the binding and the variable, never the value. On the stream of
/// the operation that asks, before its authorization is decided: the person
/// is asked for each process, and no standing rule waives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SecretRevealRequested {
    /// The operation whose process would hold the value.
    pub operation_id: OperationId,
    /// The `process:<name>` binding asked for.
    pub binding_id: crate::ids::CredentialBindingId,
    /// The environment variable the value would be put in.
    pub variable: String,
}

/// A structured value satisfied the task's `result_schema`.
///
/// Changes no state itself. `task.state.updated`, caused by it, sets
/// `TaskState.deliverable_ref`, because every execution-state change goes
/// through that event. On the task's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskDeliverableProduced {
    /// The task whose contract the value satisfies.
    pub task_id: TaskId,
    /// The invocation that produced it.
    pub invocation_id: InvocationId,
    /// How it was produced. A diagnostic, not a trust level: both mechanisms
    /// passed the same validation.
    pub mechanism: StructuredOutputMechanism,
    /// The artifact holding the value.
    pub deliverable_ref: ArtifactId,
}

/// An output-contract failure.
///
/// The value is never a `StructuredOutput` and never a deliverable, and the
/// invocation it names stays `COMPLETED`. On the invocation's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceOutputRejected {
    /// The invocation whose output was rejected.
    pub invocation_id: InvocationId,
    /// Why.
    pub reason: OutputRejectionReason,
    /// A bounded account of what was wrong.
    pub detail: String,
    /// The raw value, kept for diagnosis under ordinary retention, when there
    /// was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value_ref: Option<ArtifactId>,
}

// ── Workspaces and change sets ───────────────────────────────
//
// One event per act. A change set's files and a journal's backups are rows of
// their own tables, inserted in the same commit, rather than payload: a change
// set can touch more files than an event may be large.

/// A workspace exists and is `READY`.
///
/// Inserts the `Workspace`. On the workspace's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceCreated {
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// Which mechanism provides it.
    pub backend: WorkspaceBackendKind,
    /// How it relates to the underlying files.
    pub mode: WorkspaceMode,
    /// A root's canonical host directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path: Option<String>,
    /// A view's parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_workspace_id: Option<WorkspaceId>,
    /// A view's base revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    /// A view's base manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_manifest_artifact_id: Option<ArtifactId>,
    /// The agent that owns a view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_agent_id: Option<AgentId>,
}

impl From<&Workspace> for WorkspaceCreated {
    fn from(workspace: &Workspace) -> Self {
        Self {
            workspace_id: workspace.id,
            backend: workspace.backend,
            mode: workspace.mode,
            host_path: workspace.host_path.clone(),
            parent_workspace_id: workspace.parent_workspace_id,
            base_ref: workspace.base_ref.clone(),
            base_manifest_artifact_id: workspace.base_manifest_artifact_id,
            owner_agent_id: workspace.owner_agent_id,
        }
    }
}

/// A view reached a terminal status.
///
/// Sets its status and `ended_at?`. A root is not ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceEnded {
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `DISCARDED`, `FAILED`, `LOST` or `CORRUPT`.
    pub status: WorkspaceStatus,
    /// Why, bounded. Names no host path.
    pub reason: String,
}

/// A change set was finalized, immutable from now on.
///
/// Inserts the change set and its file changes, whose contents are already
/// stored. The counts say what it holds; the rows say which files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetCreated {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// Where the changes were made.
    pub source_workspace_id: WorkspaceId,
    /// Where they would be published.
    pub target_workspace_id: WorkspaceId,
    /// The revision they were made against.
    pub base_ref: String,
    /// Files added.
    pub added: u32,
    /// Files modified.
    pub modified: u32,
    /// Files deleted.
    pub deleted: u32,
    /// The full diff.
    pub diff_artifact_id: ArtifactId,
    /// Supporting test output.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_artifact_ids: Vec<ArtifactId>,
    /// Paths Git ignores that were left out. Additive: a change set made before
    /// this field existed has none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub excluded: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl From<&WorkspaceChangeSet> for ChangeSetCreated {
    fn from(changeset: &WorkspaceChangeSet) -> Self {
        let count = |kind| {
            u32::try_from(
                changeset
                    .file_changes
                    .iter()
                    .filter(|change| change.kind == kind)
                    .count(),
            )
            .unwrap_or(u32::MAX)
        };
        Self {
            changeset_id: changeset.id,
            source_workspace_id: changeset.source_workspace_id,
            target_workspace_id: changeset.target_workspace_id,
            base_ref: changeset.base_ref.clone(),
            added: count(FileChangeKind::Added),
            modified: count(FileChangeKind::Modified),
            deleted: count(FileChangeKind::Deleted),
            diff_artifact_id: changeset.diff_artifact_id,
            test_artifact_ids: changeset.test_artifact_ids.clone(),
            excluded: u32::try_from(changeset.excluded_paths.len()).unwrap_or(u32::MAX),
        }
    }
}

/// The publish journal was written; files may now change.
///
/// Inserts the journal with its backups and moves the change set to
/// `PUBLISHING`. Caused by the `operation.authorized` of the publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetPublishStarted {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// Its journal.
    pub journal_id: PublishJournalId,
    /// The operation that authorized it.
    pub operation_id: OperationId,
}

/// Every file was written.
///
/// Closes the journal `COMPLETED` and the change set `PUBLISHED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetPublished {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// Its journal.
    pub journal_id: PublishJournalId,
}

/// The target moved under a change set, and nothing of it is applied.
///
/// Moves the change set to `CONFLICTED`. When a journal was open it is closed
/// `ROLLED_BACK` in the same commit; a conflict found before any file changed
/// has no journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetConflicted {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// The journal rolled back, when one was open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_id: Option<PublishJournalId>,
    /// The first [`ChangeSetConflicted::LISTED_PATHS`] paths that conflicted.
    pub paths: Vec<String>,
    /// How many paths conflicted in all.
    pub conflicts: u32,
}

impl ChangeSetConflicted {
    /// How many conflicting paths are named.
    ///
    /// **Provisional.** A change set can conflict on more paths than an event
    /// may be large; sixty-four is enough to show a person what happened, and
    /// `conflicts` says how many there were.
    pub const LISTED_PATHS: usize = 64;

    /// A conflict naming at most [`Self::LISTED_PATHS`] of `paths`.
    #[must_use]
    pub fn new(
        changeset_id: ChangeSetId,
        journal_id: Option<PublishJournalId>,
        paths: &[String],
    ) -> Self {
        Self {
            changeset_id,
            journal_id,
            paths: paths.iter().take(Self::LISTED_PATHS).cloned().collect(),
            conflicts: u32::try_from(paths.len()).unwrap_or(u32::MAX),
        }
    }
}

/// A change set was declined and will not be published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetRejected {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// Why, bounded. Audit only.
    pub reason: String,
}

/// A stored policy rule was withdrawn.
///
/// Sets its `revoked_at?`. The rule is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PolicyRuleRevoked {
    /// The rule.
    pub rule_id: PolicyRuleId,
    /// Why, bounded. Audit only, for the reason
    /// [`CapabilityGrantRevoked::reason`] gives.
    pub reason: String,
}

/// A turn stopped to wait.
///
/// Moves it to `WAITING`. Not an ending: `turn.completed` is written once, when
/// the turn ends, and never carries `WAITING`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnWaiting {
    /// The turn.
    pub turn_id: TurnId,
    /// The approvals it waits for. It resumes once none is still pending.
    pub approval_ids: Vec<ApprovalRequestId>,
    /// The child agents a join waits for. Additive: a wait for approvals has
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_ids: Vec<crate::ids::AgentId>,
    /// The `QUESTION` a child's turn waits to have answered. Additive: no other
    /// wait has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<crate::ids::AgentMessageId>,
    /// The remote tasks a join waits for. Additive, as `agent_ids` is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_task_ids: Vec<crate::ids::RemoteTaskId>,
    /// The program agents' tasks a join waits for. Additive, as `agent_ids`
    /// is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub program_task_ids: Vec<crate::ids::ProgramTaskId>,
    /// The background processes a `process.wait` waits for, any one of whose
    /// ends wakes it. Additive, as `agent_ids` is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_ids: Vec<ProcessId>,
    /// The question a root's turn waits for its person to answer. Additive: no
    /// other wait has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question_id: Option<crate::ids::PersonQuestionId>,
    /// The turn waits on its session's pause, at a point where it would
    /// have started a model call. Additive, and absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// The MCP integration a held call waits to have signed in, or to be
    /// given more consent at. Woken by that integration's
    /// `integration.signed_in`. Additive: no other wait has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<crate::ids::ExtensionId>,
}

/// A Python kernel announced itself and is `RUNNING`.
///
/// Inserts the `PythonKernel`, after its process was registered by
/// `process.started`. On its session's stream; `started_at` is the event's
/// `occurred_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelStarted {
    /// The kernel.
    pub kernel_id: KernelId,
    /// Its session.
    pub session_id: SessionId,
    /// Its agent.
    pub agent_id: AgentId,
    /// Its workspace.
    pub workspace_id: WorkspaceId,
    /// The process it runs as.
    pub process_id: ProcessId,
    /// The provisioned runtime's digest.
    pub runtime_id: String,
    /// The CPython version.
    pub runtime_version: String,
    /// The locked package list's digest.
    pub package_fingerprint: String,
    /// The kernel protocol version it announced.
    pub protocol_version: String,
}

impl From<&PythonKernel> for KernelStarted {
    fn from(kernel: &PythonKernel) -> Self {
        Self {
            kernel_id: kernel.id,
            session_id: kernel.session_id,
            agent_id: kernel.agent_id,
            workspace_id: kernel.workspace_id,
            process_id: kernel.process_id,
            runtime_id: kernel.runtime_id.clone(),
            runtime_version: kernel.runtime_version.clone(),
            package_fingerprint: kernel.package_fingerprint.clone(),
            protocol_version: kernel.protocol_version.clone(),
        }
    }
}

/// A Python kernel ended.
///
/// Sets its `ENDED` status, reason and time. It follows its process's
/// `process.ended` whenever the process ended first, which is every path a
/// running host takes; only recovery at a host's start writes it first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelEnded {
    /// The kernel.
    pub kernel_id: KernelId,
    /// Why.
    pub reason: KernelEndReason,
    /// Who asked for the restart: present exactly when `reason` is
    /// `REQUESTED`, so a restart is recorded with who asked. Additive, and
    /// absent on every other ending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<PrincipalId>,
}

impl KernelEnded {
    /// A kernel ended for `reason`, which no person asked for.
    #[must_use]
    pub const fn new(kernel_id: KernelId, reason: KernelEndReason) -> Self {
        Self {
            kernel_id,
            reason,
            requested_by: None,
        }
    }

    /// A kernel ended `REQUESTED`, because `by` asked for it to be
    /// restarted.
    #[must_use]
    pub const fn requested(kernel_id: KernelId, by: PrincipalId) -> Self {
        Self {
            kernel_id,
            reason: KernelEndReason::Requested,
            requested_by: Some(by),
        }
    }

    /// Whether who asked is named exactly when a person asked.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        (self.reason == KernelEndReason::Requested) == self.requested_by.is_some()
    }
}

/// A durable namespace was saved.
///
/// Inserts the `KernelSnapshot`. The names are bounded here; the store holds
/// them all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelSnapshotCreated {
    /// The snapshot.
    pub snapshot_id: KernelSnapshotId,
    /// The kernel that saved it.
    pub kernel_id: KernelId,
    /// The saved namespace.
    pub artifact_id: ArtifactId,
    /// The first [`KernelSnapshotCreated::LISTED`] names saved.
    pub variables: Vec<String>,
    /// How many were saved in all.
    pub variable_count: u32,
    /// The first [`KernelSnapshotCreated::LISTED`] names skipped, with why.
    pub skipped: Vec<SkippedVariable>,
    /// How many were skipped in all.
    pub skipped_count: u32,
}

impl KernelSnapshotCreated {
    /// How many names of each kind an event lists.
    ///
    /// **Provisional**, for the reason [`ChangeSetConflicted::LISTED_PATHS`]
    /// gives: a namespace can hold more names than an event may be large.
    pub const LISTED: usize = 64;

    /// The most characters of a variable's name or type a listing keeps.
    ///
    /// **Provisional.** A name is the user's code's to choose, and nothing
    /// bounds it; 200 characters is longer than any name a person reads, and
    /// [`Self::LISTED`] of them stay inside an event's payload bound.
    pub const NAME_CHARS: usize = 200;
}

impl From<&KernelSnapshot> for KernelSnapshotCreated {
    fn from(snapshot: &KernelSnapshot) -> Self {
        Self {
            snapshot_id: snapshot.id,
            kernel_id: snapshot.kernel_id,
            artifact_id: snapshot.artifact_id,
            variables: snapshot
                .variables
                .iter()
                .take(Self::LISTED)
                .map(|name| listed_name(name))
                .collect(),
            variable_count: u32::try_from(snapshot.variables.len()).unwrap_or(u32::MAX),
            skipped: snapshot
                .skipped
                .iter()
                .take(Self::LISTED)
                .map(listed_skip)
                .collect(),
            skipped_count: u32::try_from(snapshot.skipped.len()).unwrap_or(u32::MAX),
        }
    }
}

/// A kernel was restored from a snapshot.
///
/// Sets the kernel's `restored_from_snapshot_id?`, and says what came back
/// and what was dropped, each bounded as [`KernelSnapshotCreated`]'s are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelRestored {
    /// The kernel.
    pub kernel_id: KernelId,
    /// The snapshot it was restored from.
    pub snapshot_id: KernelSnapshotId,
    /// The first names restored.
    pub restored: Vec<String>,
    /// How many were restored in all.
    pub restored_count: u32,
    /// The first names dropped, with why.
    pub dropped: Vec<SkippedVariable>,
    /// How many were dropped in all.
    pub dropped_count: u32,
}

impl KernelRestored {
    /// A restore listing at most [`KernelSnapshotCreated::LISTED`] of each.
    #[must_use]
    pub fn new(
        kernel_id: KernelId,
        snapshot_id: KernelSnapshotId,
        restored: &[String],
        dropped: &[SkippedVariable],
    ) -> Self {
        Self {
            kernel_id,
            snapshot_id,
            restored: restored
                .iter()
                .take(KernelSnapshotCreated::LISTED)
                .map(|name| listed_name(name))
                .collect(),
            restored_count: u32::try_from(restored.len()).unwrap_or(u32::MAX),
            dropped: dropped
                .iter()
                .take(KernelSnapshotCreated::LISTED)
                .map(listed_skip)
                .collect(),
            dropped_count: u32::try_from(dropped.len()).unwrap_or(u32::MAX),
        }
    }
}

/// A person set a session's saved namespace aside, so the next kernel
/// restores nothing saved at or before the save it names.
///
/// What a clean restart records. Nothing is deleted: the saves stay as the
/// session's artifacts. On the session's stream, attributed to the person;
/// it needs no running kernel, so it names none. Inserts the discard, in the
/// same commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelNamespaceDiscarded {
    /// The session whose namespace is set aside.
    pub session_id: SessionId,
    /// The latest save at the discard, which the next kernel does not
    /// restore, nor any save before it.
    pub snapshot_id: KernelSnapshotId,
    /// Who asked.
    pub discarded_by: PrincipalId,
}

/// Something a Python execution displayed, with each of its representations
/// stored as a `DISPLAY` artifact.
///
/// On the session's stream, caused by the execution's `operation.started`,
/// recorded as the display arrives. Immutable output, read by replay: no
/// table holds it. The event declares every representation's artifact, which
/// retains it, and carries the display's plain-text form inline up to
/// [`Self::TEXT_CHARS`] characters, so a client that shows no image still has
/// something to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelDisplayProduced {
    /// The kernel that ran the execution.
    pub kernel_id: KernelId,
    /// The execution, by the operation it is.
    pub operation_id: OperationId,
    /// Which display of the execution, from zero, in the order displayed.
    pub index: u32,
    /// Each representation kept, in the order the kernel gave them.
    pub representations: Vec<crate::kernel::DisplayRepresentation>,
    /// The plain-text form, cut to [`Self::TEXT_CHARS`] characters; absent
    /// when the display has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl KernelDisplayProduced {
    /// The most characters of the plain-text form the event carries inline.
    ///
    /// **Provisional**: a table's or a value's summary a person reads at a
    /// glance, well inside an event's payload bound; the whole form is its
    /// `text/plain` artifact.
    pub const TEXT_CHARS: usize = 2_000;

    /// The event for display `index` of `operation_id`, its plain-text form
    /// cut to [`Self::TEXT_CHARS`] characters.
    #[must_use]
    pub fn new(
        kernel_id: KernelId,
        operation_id: OperationId,
        index: u32,
        representations: Vec<crate::kernel::DisplayRepresentation>,
        text: Option<&str>,
    ) -> Self {
        Self {
            kernel_id,
            operation_id,
            index,
            representations,
            text: text.map(|text| match text.char_indices().nth(Self::TEXT_CHARS) {
                Some((end, _)) => format!("{}…", &text[..end]),
                None => text.to_owned(),
            }),
        }
    }
}

/// A person added or removed packages for a folder's kernels, recording the
/// folder's environment as it now is.
///
/// On the stream of the folder's root workspace, attributed to the person,
/// who is always the one who acted: no agent, tool or client method records
/// one. Inserts the `KernelEnvironment` and marks the folder's last one
/// replaced, in the same commit; the event declares the lock's artifact, which
/// retains it. No requirements means the folder's kernels have none, and then
/// no lock and no digest. Withheld from clients, as the kernel's events are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelEnvironmentRecorded {
    /// The record.
    pub environment_id: KernelEnvironmentId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The requirements as the person gave them, at most
    /// [`crate::kernel_environment::MAX_REQUIREMENTS`] of
    /// [`crate::kernel_environment::MAX_REQUIREMENT_BYTES`] each.
    pub requirements: Vec<String>,
    /// The hash-locked list, present exactly when there are requirements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_artifact_id: Option<ArtifactId>,
    /// The environment's digest, present exactly when there are
    /// requirements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<ContentDigest>,
    /// The CPython version it was compiled against.
    pub runtime_version: String,
    /// The folder's record it replaced, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<KernelEnvironmentId>,
    /// Who added or removed them.
    pub recorded_by: PrincipalId,
}

impl From<&crate::kernel_environment::KernelEnvironment> for KernelEnvironmentRecorded {
    fn from(record: &crate::kernel_environment::KernelEnvironment) -> Self {
        Self {
            environment_id: record.id,
            workspace_id: record.workspace_id,
            requirements: record.requirements.clone(),
            lock_artifact_id: record.lock_artifact_id,
            digest: record.digest.clone(),
            runtime_version: record.runtime_version.clone(),
            replaces: record.replaces,
            recorded_by: record.recorded_by,
        }
    }
}

/// A person signed in to a remote MCP server by OAuth, and the host keeps
/// the session.
///
/// On the integration's extension's stream, attributed to the person. The
/// session's record and tokens are outside the store, so this names the
/// sign-in and never a token, a code or a client's secret. Its commit wakes
/// every call held waiting on the integration's sign-in. Withheld from
/// clients: a client reads what is signed in from the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationSignedIn {
    /// The integration.
    pub extension_id: crate::ids::ExtensionId,
    /// The authorization server signed in at, its issuer identifier.
    pub issuer: String,
    /// The scopes it granted.
    pub scopes: Vec<String>,
    /// When the access it gave expires, if it said; renewal is the host's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<crate::time::Timestamp>,
    /// Who signed in.
    pub signed_in_by: PrincipalId,
}

/// A person signed out of a remote MCP server, and the host keeps its
/// session no longer.
///
/// On the integration's extension's stream, attributed to the person.
/// Withheld from clients, as signing in is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationSignedOut {
    /// The integration.
    pub extension_id: crate::ids::ExtensionId,
    /// Whether the issuer revoked the session; false where it offers no
    /// revocation, and the person is told to revoke the app at the server.
    pub revoked: bool,
    /// Who signed out.
    pub signed_out_by: PrincipalId,
}

/// A task read from a private source, and is tainted.
///
/// On the task's stream, once per task and kind, committed with the result
/// that caused it and inserting the `TaskTaint`. Exposed to clients: a person
/// is asked about every open-world write while it holds, and a client shows
/// why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskTainted {
    /// The task.
    pub task_id: crate::ids::TaskId,
    /// What it says.
    pub kind: crate::task::TaintKind,
    /// Whose data it read.
    #[serde(flatten)]
    pub source: crate::task::TaintSource,
    /// The read it descends from; absent for a prompt its person invoked,
    /// which no operation stands for, this event then caused by their
    /// message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The task it passed from, absent when the task's own read caused it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_task_id: Option<crate::ids::TaskId>,
}

/// A daemon at its start did not continue an interrupted task by itself,
/// and the task waits for its person's `oath session resume`. Display form
/// `TaskContinuationHeld`.
///
/// On the session's stream, the daemon as principal, recorded once per
/// task held. Names the task, the interrupted turn, why it was held, how
/// long its host was down where that was measured, and how many of its
/// latest turns were interrupted in a row. Exposed to clients, a person's to
/// see on their session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskContinuationHeld {
    /// The task that waits.
    pub task_id: crate::ids::TaskId,
    /// The turn its host's stop or death interrupted.
    pub turn_id: TurnId,
    /// Why it was not continued.
    pub reason: crate::session::ContinuationHeldReason,
    /// From the interrupted host's last sign of life to this daemon's start,
    /// in seconds; absent where no sign of life was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_seconds: Option<u64>,
    /// How many of its latest turns were interrupted in a row, this one
    /// among them.
    pub in_a_row: u32,
    /// When the backup the store was restored from was taken, as the
    /// `store.restored` its interrupted turn began before says: present
    /// exactly when `reason` is `RESTORED`, so a person is told which backup.
    /// Additive, and absent on every hold recorded before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_taken_at: Option<Timestamp>,
}

impl From<&crate::task::TaskTaint> for TaskTainted {
    fn from(taint: &crate::task::TaskTaint) -> Self {
        Self {
            task_id: taint.task_id,
            kind: taint.kind,
            source: taint.source.clone(),
            operation_id: taint.operation_id,
            from_task_id: taint.from_task_id,
        }
    }
}

/// A project instruction file's content was accepted, and is followed.
///
/// On the folder's root workspace's stream, the record being the folder's
/// and no session's. A person's acceptance names them and is attributed to
/// them; the host's, on reading a file no agent of it could have written
/// since its last accepted read, names no one. Inserts or updates the
/// `InstructionFile` in the same commit. Withheld from clients: a client reads
/// unaccepted files from the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceInstructionAccepted {
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The file, relative to the folder.
    pub path: String,
    /// The digest of the content accepted.
    pub digest: ContentDigest,
    /// The person who accepted it; absent when the host did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by: Option<PrincipalId>,
}

/// A project instruction file was read changed while an agent of this host
/// could have written it, and is not followed until a person accepts its
/// digest.
///
/// On the folder's root workspace's stream, as an acceptance is, and
/// attributed to no one: the host read it. Inserts or updates the
/// `InstructionFile` in the same commit, not accepted at `digest`. Recorded
/// when a read finds content that is not the record's, never for a read
/// that finds the same: an unchanged file needs no record. Withheld from
/// clients: a client reads unaccepted files from the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceInstructionChanged {
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The file, relative to the folder.
    pub path: String,
    /// The digest of the content read.
    pub digest: ContentDigest,
    /// What of this host could have written it since it was last accepted,
    /// the first found; absent when a file already not accepted changed
    /// again and nothing new was found, which stays not accepted until a
    /// person accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub could_have_written: Option<crate::workspace::InstructionWriter>,
}

/// A call to a remote MCP server was held unsent until its person signs in,
/// the model's or a call from an execution's code.
///
/// On the session's stream, committed as the call is held, its operation
/// still `REQUESTED`. Exposed to clients, so a client presents the held call as
/// it is held and takes it down however it ends; it names the integration and
/// the call, never a token, an address or a scope's consent text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationSignInRequested {
    /// The integration whose sign-in the call waits for.
    pub integration_id: crate::ids::ExtensionId,
    /// The held call's operation, still `REQUESTED`.
    pub operation_id: OperationId,
    /// The turn whose call it is: for a call from code, its execution's.
    pub turn_id: TurnId,
    /// The agent whose call it is.
    pub agent_id: AgentId,
    /// The call's tool, by its local name.
    pub tool: String,
    /// Whether the call came from an execution's code, which waits inside
    /// its execution, rather than from the model, whose turn waits.
    pub from_code: bool,
}

/// A person declined to sign in to a remote MCP server, and the calls held
/// for it end unsent.
///
/// On the stream of each session the decline reaches, attributed to the
/// person, naming that session's held calls. A turn's held calls end
/// `FAILED` in its commit; a call from code is ended by its own execution,
/// which reads the decline. Exposed to clients, so a client takes the held
/// calls down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationSignInDeclined {
    /// The integration the person declined to sign in to.
    pub integration_id: crate::ids::ExtensionId,
    /// The session's calls held for it, by operation.
    pub operation_ids: Vec<OperationId>,
    /// Who declined.
    pub declined_by: PrincipalId,
}

/// A host's start removed the artifacts nothing references, stored more
/// than the grace before it.
///
/// On the `SYSTEM` stream with no principal, caused by `recovery.started`,
/// committed in the transaction that deletes the records, their blobs
/// unlinked after it. Names how many and how many bytes, and the cutoff the
/// collection advanced to, never an artifact or its content. Withheld from
/// clients: it describes the host, as recovery's events do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ArtifactCollected {
    /// How many artifact records were removed.
    pub count: u64,
    /// Their content's size, in bytes, as their records gave it.
    pub bytes: u64,
    /// When the last artifact this collection examined was stored: the
    /// next start examines only what was stored after it.
    pub cutoff: Timestamp,
}

/// One tool of an integration a person accepted at a definition's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AcceptedTool {
    /// The tool, by its remote name.
    pub tool: String,
    /// The digest of the definition accepted: BLAKE3 over its remote name,
    /// its description and its input schema as the server sent them.
    pub digest: ContentDigest,
}

/// A person accepted tools of an MCP integration that were held back,
/// changed or listed after the integration's tools were first accepted, at
/// the digests of the definitions they were shown.
///
/// On the integration's extension's stream, attributed to the person.
/// Withheld from clients, as signing in is: the person who accepted is told by
/// the command that did it. Emitted by a person's acceptance, committed with
/// the mutation that accepts each tool only at the digest listed now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationToolsAccepted {
    /// The integration.
    pub extension_id: crate::ids::ExtensionId,
    /// Each tool accepted, with the digest it was accepted at.
    pub tools: Vec<AcceptedTool>,
    /// Who accepted.
    pub accepted_by: PrincipalId,
}

impl IntegrationToolsAccepted {
    /// The most tools one `integration.tools.accepted` names. An acceptance
    /// of more, every held-back tool of a large server at once, is recorded
    /// by as many events as it takes, each naming its share in name order
    /// with the mutation that accepts that share, all in one transaction, so
    /// every tool and digest accepted is still named and a definition changed
    /// since it was shown refuses the whole acceptance.
    ///
    /// **Provisional**, for [`IntegrationCatalogUpdated::MAX_CHANGED_NAMED`]'s
    /// reason: a remote name is at most the 64 characters its local name
    /// allows and so at most 256 bytes, and a digest is 71, so 64 tools are
    /// at most about 22 KiB, a third of the 64 KiB the event writer refuses
    /// past, while a listing may hold 1,000 tools, whose one event would pass
    /// it.
    pub const MAX_TOOLS_NAMED: usize = 64;
}

/// A person signed in to a remote MCP server as another account than its
/// last sign-in recorded, or where either names none, and every answer and
/// grant a person gave for it was withdrawn.
///
/// On the integration's extension's stream, attributed to the person,
/// caused by the `integration.signed_in` it is committed with, which names
/// who signed in, and causing each `policy.rule.revoked` and
/// `capability.grant.revoked` committed with it. Names how many it
/// withdrew, never an account. Withheld from clients, as signing in is: the
/// person is told by the command that signed in, and at the shell and the
/// editor by the next question about one of the integration's calls. Emitted
/// by a sign-in, which compares its account with the last one recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct IntegrationAccountChanged {
    /// The integration.
    pub extension_id: crate::ids::ExtensionId,
    /// How many standing answers, user-layer rules a person's answer made
    /// for it, were revoked.
    pub rules_revoked: u32,
    /// How many active grants scoped to it, a task's or a session's, were
    /// revoked.
    pub grants_revoked: u32,
}

/// A restore point was taken: a span of a root agent's work in its folder
/// began, or a restore's own span did. Display form `RestorePointTaken`.
///
/// On the session's stream, committed with the restore point's row and its
/// scan's, before the span's first operation starts. Names identities and
/// counts, never a path's content or digest. Exposed to clients, so a person is
/// told as the turn begins when a restore point is partial, holds nothing, or
/// leaves a large ignored directory out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestorePointTaken {
    /// The restore point.
    pub restore_point_id: crate::ids::RestorePointId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The turn whose span it is; exactly one of this and `restore_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    /// The restore whose own span it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_id: Option<crate::ids::RestoreId>,
    /// Why it was taken.
    pub reason: crate::restore::RestorePointReason,
    /// The scan that took it.
    pub scan_id: crate::ids::WorkspaceScanId,
    /// How much of the folder it holds.
    pub coverage: crate::restore::RestoreCoverage,
    /// How many entries it kept.
    pub kept: u64,
    /// How many it did not keep, by reason; absent when none.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub not_kept: std::collections::BTreeMap<crate::restore::NotKept, u64>,
    /// How many large ignored directories it left out.
    pub left_out: u32,
}

/// A restore point was closed: its span ended, and its changes are recorded
/// with who could have made each. Display form `RestorePointClosed`.
///
/// On the session's stream, committed with the closing scan and the
/// restore point's change list. Exposed to clients, so a client says how many
/// files a span changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestorePointClosed {
    /// The restore point.
    pub restore_point_id: crate::ids::RestorePointId,
    /// The scan that closed it.
    pub scan_id: crate::ids::WorkspaceScanId,
    /// How it was closed.
    pub closed_by: crate::restore::RestorePointClosedBy,
    /// Its changes counted by kind and by writer.
    pub changes: crate::restore::ChangeCounts,
}

/// A person's restore began: its plan verified and its journal opened,
/// nothing archived or written yet. Display form `RestoreStarted`.
///
/// On the session's stream, attributed to the person, committed with the
/// `RestoreJournal`, its points and its paths, the plan stored whole as an
/// artifact; the restore's `session.archived` and its fork's
/// `session.created` are caused by it. Names at most
/// [`Self::POINTS_NAMED`] of the restore points it undoes, `points` counting
/// them all, since the journal holds every one. Exposed to clients with a body
/// naming identities and counts, never the plan's digest or its artifact.
/// Emitted by a person's restore (`oath_runtime`'s
/// `InProcessSessionRuntime::restore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestoreStarted {
    /// The restore, by its journal.
    pub restore_id: crate::ids::RestoreId,
    /// What it undoes.
    pub target: crate::restore::RestoreTarget,
    /// The digest of the plan the person was shown.
    pub plan_digest: ContentDigest,
    /// The plan, stored whole.
    pub plan_artifact_id: ArtifactId,
    /// The restore points it undoes, newest first, at most
    /// [`Self::POINTS_NAMED`].
    pub point_ids: Vec<crate::ids::RestorePointId>,
    /// How many restore points it undoes.
    pub points: u32,
    /// The checkpoint the fork starts from; absent for a redo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<crate::ids::CheckpointId>,
    /// The session its completion creates; absent for a redo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_session_id: Option<SessionId>,
    /// How many paths it restores.
    pub restores: u64,
    /// How many it leaves.
    pub leaves: u64,
    /// The person who asked.
    pub requested_by: PrincipalId,
}

impl RestoreStarted {
    /// The most restore points one `workspace.restore.started` names.
    ///
    /// **Provisional**: a session keeps 50 turns and restores, each a span or a
    /// few, while a turn that waited often has more; 256 identities are about
    /// 13 KiB, a fifth of the 64 KiB the event writer refuses past, and
    /// `points` counts every one.
    pub const POINTS_NAMED: usize = 256;

    /// A start naming at most [`Self::POINTS_NAMED`] of `point_ids` and
    /// counting them all.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        restore_id: crate::ids::RestoreId,
        target: crate::restore::RestoreTarget,
        plan_digest: ContentDigest,
        plan_artifact_id: ArtifactId,
        point_ids: &[crate::ids::RestorePointId],
        checkpoint_id: Option<crate::ids::CheckpointId>,
        fork_session_id: Option<SessionId>,
        (restores, leaves): (u64, u64),
        requested_by: PrincipalId,
    ) -> Self {
        Self {
            restore_id,
            target,
            plan_digest,
            plan_artifact_id,
            point_ids: point_ids.iter().take(Self::POINTS_NAMED).copied().collect(),
            points: u32::try_from(point_ids.len()).unwrap_or(u32::MAX),
            checkpoint_id,
            fork_session_id,
            restores,
            leaves,
            requested_by,
        }
    }
}

/// A person's restore completed: the folder put back and the conversation
/// continued in its fork, or for a redo in the original brought back. Display
/// form `WorkspaceRestored`.
///
/// On the session's stream, attributed to the person, committed with the
/// journal `COMPLETED` and, for an undo, the fork's records. Names at most
/// [`Self::INSTRUCTION_FILES_NAMED`] instruction files it wrote, each path
/// kept as a protected path's listing keeps one, `instruction_files_written`
/// counting them all. Exposed to clients, the one restore event whose body
/// names an artifact, its difference. Emitted by a restore's completion, a
/// redo's or an undo's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceRestored {
    /// The restore, by its journal.
    pub restore_id: crate::ids::RestoreId,
    /// How many paths each disposition took.
    pub dispositions: std::collections::BTreeMap<crate::restore::RestoreDisposition, u64>,
    /// The instruction files it wrote, by path; absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instruction_files: Vec<String>,
    /// How many instruction files it wrote.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub instruction_files_written: u32,
    /// The unified difference of the text files it wrote, an artifact of
    /// kind `DIFF`; absent when it wrote no text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_artifact_id: Option<ArtifactId>,
    /// The session the conversation continues in.
    pub continued_in: SessionId,
    /// The person who asked.
    pub requested_by: PrincipalId,
}

impl WorkspaceRestored {
    /// The most instruction files one `workspace.restored` names.
    ///
    /// **Provisional**, as [`ProtectedPathAttempt::LISTED_PATHS`] is: a
    /// folder holds a handful, and each path is kept to
    /// [`ProtectedPathAttempt::PATH_CHARS`] and all of them to
    /// [`ProtectedPathAttempt::LISTED_BYTES`], so the record stays within
    /// the store's bound on one event whatever the folder names its paths.
    pub const INSTRUCTION_FILES_NAMED: usize = 64;

    /// A completion naming at most [`Self::INSTRUCTION_FILES_NAMED`] of
    /// `instruction_files`, bounded as a protected path's listing is, and
    /// counting them all.
    #[must_use]
    pub fn new(
        restore_id: crate::ids::RestoreId,
        dispositions: std::collections::BTreeMap<crate::restore::RestoreDisposition, u64>,
        instruction_files: &[String],
        diff_artifact_id: Option<ArtifactId>,
        continued_in: SessionId,
        requested_by: PrincipalId,
    ) -> Self {
        let mut budget = ProtectedPathAttempt::LISTED_BYTES;
        Self {
            restore_id,
            dispositions,
            instruction_files: instruction_files
                .iter()
                .take(Self::INSTRUCTION_FILES_NAMED)
                .map(|path| listed_path(path))
                .take_while(|path| within_budget(path, &mut budget))
                .collect(),
            instruction_files_written: u32::try_from(instruction_files.len()).unwrap_or(u32::MAX),
            diff_artifact_id,
            continued_in,
            requested_by,
        }
    }
}

/// A person's restore was rolled back: every path it wrote put back, no
/// fork made, and the session unarchived where it had been archived. Display
/// form `RestoreRolledBack`.
///
/// On the session's stream, attributed to the person, committed with the
/// journal `ROLLED_BACK`, and caused by what made it roll back: the
/// recovery that settled it, or the restore's own start. Names the path
/// that changed, kept as a protected path's listing keeps one, or none, and
/// the host's words for why: the disk's reason, the archive's failure, a
/// filesystem that refused the exchange. Exposed to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestoreRolledBack {
    /// The restore, by its journal.
    pub restore_id: crate::ids::RestoreId,
    /// The first path found changed, relative to the folder; absent when
    /// none was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Why, in the host's words.
    pub reason: String,
    /// The person who asked.
    pub requested_by: PrincipalId,
}

impl RestoreRolledBack {
    /// The most characters of `reason` a rollback records.
    ///
    /// **Provisional**: the host writes the reason, a sentence or two; a
    /// disk's or a filesystem's own message is kept to this, so the record
    /// is never refused for its size.
    pub const REASON_CHARS: usize = 1_000;

    /// A rollback naming `path`, kept as a protected path's listing keeps
    /// one, and `reason`, kept to [`Self::REASON_CHARS`].
    #[must_use]
    pub fn new(
        restore_id: crate::ids::RestoreId,
        path: Option<&str>,
        reason: &str,
        requested_by: PrincipalId,
    ) -> Self {
        Self {
            restore_id,
            path: path.map(listed_path),
            reason: reason.chars().take(Self::REASON_CHARS).collect(),
            requested_by,
        }
    }
}

/// An expiry pass removed restore points past retention and what nothing
/// kept or open needs. Display form `RestorePointsExpired`.
///
/// On the `SYSTEM` stream with no principal, committed with the rows it
/// marks `EXPIRED` and removes, its blobs unlinked after. Counts and bytes
/// alone, never a folder, a path or a digest. Withheld from clients, as
/// `artifact.collected` is: it describes the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestorePointsExpired {
    /// How many restore points it marked `EXPIRED`.
    pub restore_points: u64,
    /// How many scans' states it removed, their rows marked `EXPIRED`.
    pub scans: u64,
    /// How many blobs it removed.
    pub blobs: u64,
    /// Their stored bytes.
    pub bytes: u64,
}

/// A person's `oath restore` put a backup's store in place. Display form
/// `StoreRestored`.
///
/// On the `SYSTEM` stream with no principal, appended to the staged store
/// before any rename puts it in place, so a store in place after a restore
/// always holds it, and every event the backup held precedes it in the
/// ledger's order, whatever the clocks of the two machines said. A daemon
/// at its start holds `RESTORED` every task whose latest interrupted turn
/// began before the latest one. Its payload is the backup's manifest's
/// account of itself, never a path. Withheld from clients, as
/// `recovery.started` is: it describes the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct StoreRestored {
    /// When the backup was taken, as its manifest says.
    pub backup_taken_at: Timestamp,
    /// The version of oath that took it, as its manifest says, kept to
    /// [`Self::VERSION_CHARS`] characters, none a control character.
    pub backup_oath_version: String,
    /// The schema the backup's state store was taken at.
    pub backup_schema: i64,
    /// Whether the restore was asked to put back the credentials the
    /// backup holds (`--with-credentials`).
    pub with_credentials: bool,
}

impl StoreRestored {
    /// The most characters of the backup's version an event keeps.
    ///
    /// **Provisional**: a version is a few dozen characters at most; a
    /// manifest is a person's file, and one that names more is cut rather
    /// than trusted to be small.
    pub const VERSION_CHARS: usize = 64;

    /// The record of a restore of the backup `taken_at` by oath `version`,
    /// its state store at `schema`: the version's control characters
    /// dropped and the rest kept to [`Self::VERSION_CHARS`].
    #[must_use]
    pub fn new(taken_at: Timestamp, version: &str, schema: i64, with_credentials: bool) -> Self {
        Self {
            backup_taken_at: taken_at,
            backup_oath_version: version
                .chars()
                .filter(|c| !c.is_control())
                .take(Self::VERSION_CHARS)
                .collect(),
            backup_schema: schema,
            with_credentials,
        }
    }
}

/// A name as a kernel listing keeps it: at most
/// [`KernelSnapshotCreated::NAME_CHARS`] characters.
fn listed_name(name: &str) -> String {
    match name.char_indices().nth(KernelSnapshotCreated::NAME_CHARS) {
        Some((end, _)) => format!("{}…", &name[..end]),
        None => name.to_owned(),
    }
}

fn listed_skip(skipped: &SkippedVariable) -> SkippedVariable {
    SkippedVariable {
        name: listed_name(&skipped.name),
        type_name: listed_name(&skipped.type_name),
        reason: skipped.reason,
    }
}

/// A waiting turn returned to `RUNNING`.
///
/// Caused by the event that answered what it waited for, such as an
/// approval's resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnResumed {
    /// The turn.
    pub turn_id: TurnId,
}

/// The person said something to a turn as it worked, or as it waited.
///
/// Recorded only while its turn runs or waits. It starts no turn: that one is given it after
/// what it is about, and a message no turn was given before the last ended starts the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnMessageReceived {
    /// The turn it was said to.
    pub turn_id: TurnId,
    /// What was said, and what came with it.
    pub message: UserMessageReceived,
    /// Whether the turn is to hear it at once: the answer it is writing ends where it is, and
    /// so does what it is running. Omitted where it is not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub now: bool,
}

/// A turn's model is given what its person said to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnMessageHeard {
    /// The turn.
    pub turn_id: TurnId,
    /// The [`TurnMessageReceived`] events, in the order they were said.
    pub messages: Vec<EventId>,
    /// Which of the turn's model calls they stand after, counted from 0: that answer and what
    /// its calls returned. Absent for what was said before the first was answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u32>,
}

/// The person took back what they had said to a turn.
///
/// A turn's model that was not given it yet is not, no turn is begun to answer it, and it is no part
/// of the conversation. One that was given it before keeps it. A turn that was begun to answer it is
/// stopped, and what was said to that beside it is answered by the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnMessageWithdrawn {
    /// The turn it was said to.
    pub turn_id: TurnId,
    /// The [`TurnMessageReceived`] event.
    pub message: EventId,
}

/// A browser was started for an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BrowserStarted {
    /// It, as it began.
    pub run: crate::browser::BrowserRun,
}

/// A page of a browser's went to another address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BrowserNavigated {
    /// The browser.
    pub browser_id: crate::ids::BrowserId,
    /// Its tab.
    pub tab: String,
    /// Where it went, without what follows the path: a query may hold what a page was told.
    pub address: String,
}

/// A browser's pages asked something of hosts they had not before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BrowserLoaded {
    /// The browser.
    pub browser_id: crate::ids::BrowserId,
    /// Each host, with its port where the address said one.
    pub hosts: Vec<String>,
    /// How many more there were than are named.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more: u32,
}

/// A person took a browser from its agent, or gave it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BrowserTakenOver {
    /// The browser.
    pub browser_id: crate::ids::BrowserId,
    /// Whose word it was.
    pub by: PrincipalId,
    /// Whether they have it now.
    pub taken: bool,
    /// Whether they typed anything while they had it: it is worked from then on as one its
    /// person is signed in to is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub typed: bool,
}

/// A browser ended, and its pages with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BrowserEnded {
    /// The browser.
    pub browser_id: crate::ids::BrowserId,
    /// Why.
    pub reason: crate::browser::BrowserEndReason,
}

/// A durable event's typed payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "type", content = "data")]
#[non_exhaustive]
pub enum DomainEvent {
    /// See [`SessionCreated`].
    #[serde(rename = "session.created")]
    SessionCreated(SessionCreated),
    /// See [`UserMessageReceived`].
    #[serde(rename = "session.user_message.received")]
    UserMessageReceived(UserMessageReceived),
    /// See [`TurnStarted`].
    #[serde(rename = "turn.started")]
    TurnStarted(TurnStarted),
    /// See [`ContextDemandPlanned`].
    #[serde(rename = "context.demand.planned")]
    ContextDemandPlanned(ContextDemandPlanned),
    /// See [`RouteSelected`].
    #[serde(rename = "inference.route.selected")]
    RouteSelected(RouteSelected),
    /// See [`ContextCompilationStarted`].
    #[serde(rename = "context.compilation.started")]
    ContextCompilationStarted(ContextCompilationStarted),
    /// See [`ContextCompiled`].
    #[serde(rename = "context.compiled")]
    ContextCompiled(ContextCompiled),
    /// See [`InferenceInvocationStarted`].
    #[serde(rename = "inference.invocation.started")]
    InferenceInvocationStarted(InferenceInvocationStarted),
    /// See [`InferenceInvocationCompleted`].
    #[serde(rename = "inference.invocation.completed")]
    InferenceInvocationCompleted(InferenceInvocationCompleted),
    /// See [`ToolCallRequested`].
    #[serde(rename = "tool.call.requested")]
    ToolCallRequested(ToolCallRequested),
    /// See [`OperationAuthorized`].
    #[serde(rename = "operation.authorized")]
    OperationAuthorized(OperationAuthorized),
    /// See [`OperationStarted`].
    #[serde(rename = "operation.started")]
    OperationStarted(OperationStarted),
    /// See [`OperationCompleted`].
    #[serde(rename = "operation.completed")]
    OperationCompleted(OperationCompleted),
    /// See [`OperationFailed`].
    #[serde(rename = "operation.failed")]
    OperationFailed(OperationFailed),
    /// See [`OperationDispatched`].
    #[serde(rename = "operation.dispatched")]
    OperationDispatched(OperationDispatched),
    /// See [`OperationCancelled`].
    #[serde(rename = "operation.cancelled")]
    OperationCancelled(OperationCancelled),
    /// See [`OperationUnknown`].
    #[serde(rename = "operation.unknown")]
    OperationUnknown(OperationUnknown),
    /// See [`OperationResolved`].
    #[serde(rename = "operation.resolved")]
    OperationResolved(OperationResolved),
    /// See [`CapabilityGrantExpired`].
    #[serde(rename = "capability.grant.expired")]
    CapabilityGrantExpired(CapabilityGrantExpired),
    /// See [`CapabilityGrantInvalidated`].
    #[serde(rename = "capability.grant.invalidated")]
    CapabilityGrantInvalidated(CapabilityGrantInvalidated),
    /// See [`CapabilityGrantHeld`].
    #[serde(rename = "capability.grant.held")]
    CapabilityGrantHeld(CapabilityGrantHeld),
    /// See [`CapabilityGrantReleased`].
    #[serde(rename = "capability.grant.released")]
    CapabilityGrantReleased(CapabilityGrantReleased),
    /// See [`RecoveryStarted`].
    #[serde(rename = "recovery.started")]
    RecoveryStarted(RecoveryStarted),
    /// See [`RecoveryCompleted`].
    #[serde(rename = "recovery.completed")]
    RecoveryCompleted(RecoveryCompleted),
    /// See [`TaskStateUpdated`].
    #[serde(rename = "task.state.updated")]
    TaskStateUpdated(TaskStateUpdated),
    /// See [`AssistantMessageCompleted`].
    #[serde(rename = "session.assistant_message.completed")]
    AssistantMessageCompleted(AssistantMessageCompleted),
    /// See [`AssistantProgressRecorded`].
    #[serde(rename = "session.assistant_progress.recorded")]
    AssistantProgressRecorded(AssistantProgressRecorded),
    /// See [`TurnCompleted`].
    #[serde(rename = "turn.completed")]
    TurnCompleted(TurnCompleted),
    /// See [`CapabilityGrantIssued`].
    #[serde(rename = "capability.grant.issued")]
    CapabilityGrantIssued(CapabilityGrantIssued),
    /// See [`CapabilityGrantConsumed`].
    #[serde(rename = "capability.grant.consumed")]
    CapabilityGrantConsumed(CapabilityGrantConsumed),
    /// See [`CapabilityGrantRevoked`].
    #[serde(rename = "capability.grant.revoked")]
    CapabilityGrantRevoked(CapabilityGrantRevoked),
    /// See [`PolicyRuleCreated`].
    #[serde(rename = "policy.rule.created")]
    PolicyRuleCreated(PolicyRuleCreated),
    /// See [`ApprovalRequested`].
    #[serde(rename = "approval.requested")]
    ApprovalRequested(ApprovalRequested),
    /// See [`ApprovalGranted`].
    #[serde(rename = "approval.granted")]
    ApprovalGranted(ApprovalGranted),
    /// See [`ApprovalDenied`].
    #[serde(rename = "approval.denied")]
    ApprovalDenied(ApprovalDenied),
    /// See [`ApprovalExpired`].
    #[serde(rename = "approval.expired")]
    ApprovalExpired(ApprovalExpired),
    /// See [`ApprovalCancelled`].
    #[serde(rename = "approval.cancelled")]
    ApprovalCancelled(ApprovalCancelled),
    /// See [`ApprovalPresented`].
    #[serde(rename = "approval.presented")]
    ApprovalPresented(ApprovalPresented),
    /// See [`WorkspaceTrustGranted`].
    #[serde(rename = "workspace.trust.granted")]
    WorkspaceTrustGranted(WorkspaceTrustGranted),
    /// See [`WorkspaceTrustRevoked`].
    #[serde(rename = "workspace.trust.revoked")]
    WorkspaceTrustRevoked(WorkspaceTrustRevoked),
    /// See [`CapabilityDenied`].
    #[serde(rename = "capability.denied")]
    CapabilityDenied(CapabilityDenied),
    /// See [`CapabilityApprovalRequired`].
    #[serde(rename = "capability.approval_required")]
    CapabilityApprovalRequired(CapabilityApprovalRequired),
    /// See [`ProcessStarted`].
    #[serde(rename = "process.started")]
    ProcessStarted(ProcessStarted),
    /// See [`ProcessEnded`].
    #[serde(rename = "process.ended")]
    ProcessEnded(ProcessEnded),
    /// See [`SandboxDenied`].
    #[serde(rename = "sandbox.denied")]
    SandboxDenied(SandboxDenied),
    /// See [`SandboxCoverChanged`].
    #[serde(rename = "sandbox.cover.changed")]
    SandboxCoverChanged(SandboxCoverChanged),
    /// See [`SettingProposed`].
    #[serde(rename = "setting.proposed")]
    SettingProposed(SettingProposed),
    /// See [`SettingBegun`].
    #[serde(rename = "setting.begun")]
    SettingBegun(SettingBegun),
    /// See [`SettingStopped`].
    #[serde(rename = "setting.stopped")]
    SettingStopped(SettingStopped),
    /// See [`SettingApplied`].
    #[serde(rename = "setting.applied")]
    SettingApplied(SettingApplied),
    /// See [`SettingChecked`].
    #[serde(rename = "setting.checked")]
    SettingChecked(SettingChecked),
    /// See [`SettingUndone`].
    #[serde(rename = "setting.undone")]
    SettingUndone(SettingUndone),
    /// See [`SettingDismissed`].
    #[serde(rename = "setting.dismissed")]
    SettingDismissed(SettingDismissed),
    /// See [`ProtectedPathAttempt`].
    #[serde(rename = "workspace.protected_path.attempted")]
    ProtectedPathAttempt(ProtectedPathAttempt),
    /// See [`EgressDenied`].
    #[serde(rename = "egress.denied")]
    EgressDenied(EgressDenied),
    /// See [`EgressUsed`].
    #[serde(rename = "egress.used")]
    EgressUsed(EgressUsed),
    /// See [`SecretRevealRequested`].
    #[serde(rename = "secret.reveal.requested")]
    SecretRevealRequested(SecretRevealRequested),
    /// See [`TaskDeliverableProduced`].
    #[serde(rename = "task.deliverable.produced")]
    TaskDeliverableProduced(TaskDeliverableProduced),
    /// See [`InferenceOutputRejected`].
    #[serde(rename = "inference.output.rejected")]
    InferenceOutputRejected(InferenceOutputRejected),
    /// See [`WorkspaceCreated`].
    #[serde(rename = "workspace.created")]
    WorkspaceCreated(WorkspaceCreated),
    /// See [`WorkspaceEnded`].
    #[serde(rename = "workspace.ended")]
    WorkspaceEnded(WorkspaceEnded),
    /// See [`ChangeSetCreated`].
    #[serde(rename = "changeset.created")]
    ChangeSetCreated(ChangeSetCreated),
    /// See [`ChangeSetPublishStarted`].
    #[serde(rename = "changeset.publish.started")]
    ChangeSetPublishStarted(ChangeSetPublishStarted),
    /// See [`ChangeSetPublished`].
    #[serde(rename = "changeset.published")]
    ChangeSetPublished(ChangeSetPublished),
    /// See [`ChangeSetConflicted`].
    #[serde(rename = "changeset.conflicted")]
    ChangeSetConflicted(ChangeSetConflicted),
    /// See [`ChangeSetRejected`].
    #[serde(rename = "changeset.rejected")]
    ChangeSetRejected(ChangeSetRejected),
    /// See [`PolicyRuleRevoked`].
    #[serde(rename = "policy.rule.revoked")]
    PolicyRuleRevoked(PolicyRuleRevoked),
    /// See [`TurnResumed`].
    #[serde(rename = "turn.resumed")]
    TurnResumed(TurnResumed),
    /// See [`TurnWaiting`].
    #[serde(rename = "turn.waiting")]
    TurnWaiting(TurnWaiting),
    /// See [`KernelStarted`].
    #[serde(rename = "kernel.started")]
    KernelStarted(KernelStarted),
    /// See [`KernelEnded`].
    #[serde(rename = "kernel.ended")]
    KernelEnded(KernelEnded),
    /// See [`KernelSnapshotCreated`].
    #[serde(rename = "kernel.snapshot.created")]
    KernelSnapshotCreated(KernelSnapshotCreated),
    /// See [`KernelRestored`].
    #[serde(rename = "kernel.restored")]
    KernelRestored(KernelRestored),
    /// See [`KernelNamespaceDiscarded`].
    #[serde(rename = "kernel.namespace.discarded")]
    KernelNamespaceDiscarded(KernelNamespaceDiscarded),
    /// See [`KernelDisplayProduced`].
    #[serde(rename = "kernel.display.produced")]
    KernelDisplayProduced(KernelDisplayProduced),
    /// See [`KernelEnvironmentRecorded`].
    #[serde(rename = "kernel.environment.recorded")]
    KernelEnvironmentRecorded(KernelEnvironmentRecorded),
    /// See [`IntegrationSignedIn`].
    #[serde(rename = "integration.signed_in")]
    IntegrationSignedIn(IntegrationSignedIn),
    /// See [`IntegrationSignedOut`].
    #[serde(rename = "integration.signed_out")]
    IntegrationSignedOut(IntegrationSignedOut),
    /// See [`TaskTainted`].
    #[serde(rename = "task.tainted")]
    TaskTainted(TaskTainted),
    /// See [`TaskContinuationHeld`].
    #[serde(rename = "task.continuation.held")]
    TaskContinuationHeld(TaskContinuationHeld),
    /// See [`StoreRestored`].
    #[serde(rename = "store.restored")]
    StoreRestored(StoreRestored),
    /// See [`WorkspaceInstructionAccepted`].
    #[serde(rename = "workspace.instruction.accepted")]
    WorkspaceInstructionAccepted(WorkspaceInstructionAccepted),
    /// See [`WorkspaceInstructionChanged`].
    #[serde(rename = "workspace.instruction.changed")]
    WorkspaceInstructionChanged(WorkspaceInstructionChanged),
    /// See [`IntegrationSignInRequested`].
    #[serde(rename = "integration.sign_in.requested")]
    IntegrationSignInRequested(IntegrationSignInRequested),
    /// See [`IntegrationSignInDeclined`].
    #[serde(rename = "integration.sign_in.declined")]
    IntegrationSignInDeclined(IntegrationSignInDeclined),
    /// See [`ArtifactCollected`].
    #[serde(rename = "artifact.collected")]
    ArtifactCollected(ArtifactCollected),
    /// See [`IntegrationToolsAccepted`].
    #[serde(rename = "integration.tools.accepted")]
    IntegrationToolsAccepted(IntegrationToolsAccepted),
    /// See [`IntegrationAccountChanged`].
    #[serde(rename = "integration.account_changed")]
    IntegrationAccountChanged(IntegrationAccountChanged),
    /// See [`RestorePointTaken`].
    #[serde(rename = "workspace.restore_point.taken")]
    RestorePointTaken(RestorePointTaken),
    /// See [`RestorePointClosed`].
    #[serde(rename = "workspace.restore_point.closed")]
    RestorePointClosed(RestorePointClosed),
    /// See [`RestoreStarted`].
    #[serde(rename = "workspace.restore.started")]
    RestoreStarted(RestoreStarted),
    /// See [`WorkspaceRestored`].
    #[serde(rename = "workspace.restored")]
    WorkspaceRestored(WorkspaceRestored),
    /// See [`RestoreRolledBack`].
    #[serde(rename = "workspace.restore.rolled_back")]
    RestoreRolledBack(RestoreRolledBack),
    /// See [`RestorePointsExpired`].
    #[serde(rename = "workspace.restore_point.expired")]
    RestorePointsExpired(RestorePointsExpired),
    /// See [`MemoryProposalCreated`].
    #[serde(rename = "memory.proposal.created")]
    MemoryProposalCreated(MemoryProposalCreated),
    /// See [`MemoryProposalRefused`].
    #[serde(rename = "memory.proposal.refused")]
    MemoryProposalRefused(MemoryProposalRefused),
    /// See [`MemoryCurated`].
    #[serde(rename = "memory.curated")]
    MemoryCurated(MemoryCurated),
    /// See [`MemoryCreated`].
    #[serde(rename = "memory.created")]
    MemoryCreated(MemoryCreated),
    /// See [`MemoryEvidenceAdded`].
    #[serde(rename = "memory.evidence.added")]
    MemoryEvidenceAdded(MemoryEvidenceAdded),
    /// See [`MemoryRelationAdded`].
    #[serde(rename = "memory.relation.added")]
    MemoryRelationAdded(MemoryRelationAdded),
    /// See [`MemoryVerified`].
    #[serde(rename = "memory.verified")]
    MemoryVerified(MemoryVerified),
    /// See [`MemoryRetracted`].
    #[serde(rename = "memory.retracted")]
    MemoryRetracted(MemoryRetracted),
    /// See [`MemorySuperseded`].
    #[serde(rename = "memory.superseded")]
    MemorySuperseded(MemorySuperseded),
    /// See [`MemoryExpired`].
    #[serde(rename = "memory.expired")]
    MemoryExpired(MemoryExpired),
    /// See [`MemoryRetentionChanged`].
    #[serde(rename = "memory.retention.changed")]
    MemoryRetentionChanged(MemoryRetentionChanged),
    /// See [`MemoryForgotten`].
    #[serde(rename = "memory.forgotten")]
    MemoryForgotten(MemoryForgotten),
    /// See [`MemoryScopeQuestionRaised`].
    #[serde(rename = "memory.scope_question.raised")]
    MemoryScopeQuestionRaised(MemoryScopeQuestionRaised),
    /// See [`MemoryScopeQuestionAnswered`].
    #[serde(rename = "memory.scope_question.answered")]
    MemoryScopeQuestionAnswered(MemoryScopeQuestionAnswered),
    /// See [`MemoryScopeQuestionWithdrawn`].
    #[serde(rename = "memory.scope_question.withdrawn")]
    MemoryScopeQuestionWithdrawn(MemoryScopeQuestionWithdrawn),
    /// See [`MemoryConsolidationStarted`].
    #[serde(rename = "memory.consolidation.started")]
    MemoryConsolidationStarted(MemoryConsolidationStarted),
    /// See [`MemoryConsolidationCompleted`].
    #[serde(rename = "memory.consolidation.completed")]
    MemoryConsolidationCompleted(MemoryConsolidationCompleted),
    /// See [`MemoryRecalled`].
    #[serde(rename = "memory.recalled")]
    MemoryRecalled(MemoryRecalled),
    /// See [`EmbeddingSpaceCreated`].
    #[serde(rename = "memory.embedding_space.created")]
    EmbeddingSpaceCreated(EmbeddingSpaceCreated),
    /// See [`MemoryIndexRebuilt`].
    #[serde(rename = "memory.index.rebuilt")]
    MemoryIndexRebuilt(MemoryIndexRebuilt),
    /// See [`SessionClosed`].
    #[serde(rename = "session.closed")]
    SessionClosed(SessionClosed),
    /// See [`ContextCheckpointCreated`].
    #[serde(rename = "context.checkpoint.created")]
    ContextCheckpointCreated(ContextCheckpointCreated),
    /// See [`TaskCreated`].
    #[serde(rename = "task.created")]
    TaskCreated(TaskCreated),
    /// See [`AgentAdmitted`].
    #[serde(rename = "agent.admitted")]
    AgentAdmitted(AgentAdmitted),
    /// See [`AgentStarted`].
    #[serde(rename = "agent.started")]
    AgentStarted(AgentStarted),
    /// See [`AgentEnded`].
    #[serde(rename = "agent.ended")]
    AgentEnded(AgentEnded),
    /// See [`AgentResultRecorded`].
    #[serde(rename = "agent.result.recorded")]
    AgentResultRecorded(AgentResultRecorded),
    /// See [`BudgetAllocated`].
    #[serde(rename = "budget.allocated")]
    BudgetAllocated(BudgetAllocated),
    /// See [`BudgetReleased`].
    #[serde(rename = "budget.released")]
    BudgetReleased(BudgetReleased),
    /// See [`WorkingMemoryItemCreated`].
    #[serde(rename = "working_memory.item.created")]
    WorkingMemoryItemCreated(WorkingMemoryItemCreated),
    /// See [`WorkingMemoryItemExpired`].
    #[serde(rename = "working_memory.item.expired")]
    WorkingMemoryItemExpired(WorkingMemoryItemExpired),
    /// See [`ChangeSetVerified`].
    #[serde(rename = "changeset.verified")]
    ChangeSetVerified(ChangeSetVerified),
    /// See [`AgentMessageSent`].
    #[serde(rename = "agent.message.sent")]
    AgentMessageSent(AgentMessageSent),
    /// See [`AgentMessageRead`].
    #[serde(rename = "agent.message.read")]
    AgentMessageRead(AgentMessageRead),
    /// See [`ExtensionInstalled`].
    #[serde(rename = "extension.installed")]
    ExtensionInstalled(ExtensionInstalled),
    /// See [`ExtensionEnabled`].
    #[serde(rename = "extension.enabled")]
    ExtensionEnabled(ExtensionEnabled),
    /// See [`EditorServerForgotten`].
    #[serde(rename = "extension.editor_server.forgotten")]
    EditorServerForgotten(EditorServerForgotten),
    /// See [`ExtensionDisabled`].
    #[serde(rename = "extension.disabled")]
    ExtensionDisabled(ExtensionDisabled),
    /// See [`ExtensionPluginStarted`].
    #[serde(rename = "extension.plugin.started")]
    ExtensionPluginStarted(ExtensionPluginStarted),
    /// See [`ExtensionPluginHealthChanged`].
    #[serde(rename = "extension.plugin.health_changed")]
    ExtensionPluginHealthChanged(ExtensionPluginHealthChanged),
    /// See [`ExtensionPluginStopped`].
    #[serde(rename = "extension.plugin.stopped")]
    ExtensionPluginStopped(ExtensionPluginStopped),
    /// See [`SkillActivated`].
    #[serde(rename = "skill.activated")]
    SkillActivated(SkillActivated),
    /// See [`SkillReferenceLoaded`].
    #[serde(rename = "skill.reference.loaded")]
    SkillReferenceLoaded(SkillReferenceLoaded),
    /// See [`IntegrationCatalogUpdated`].
    #[serde(rename = "integration.catalog.updated")]
    IntegrationCatalogUpdated(IntegrationCatalogUpdated),
    /// See [`IntegrationCardRecorded`].
    #[serde(rename = "integration.card.recorded")]
    IntegrationCardRecorded(IntegrationCardRecorded),
    /// See [`RemoteTaskCreated`].
    #[serde(rename = "remote_task.created")]
    RemoteTaskCreated(RemoteTaskCreated),
    /// See [`RemoteTaskUpdated`].
    #[serde(rename = "remote_task.updated")]
    RemoteTaskUpdated(RemoteTaskUpdated),
    /// See [`RemoteTaskEnded`].
    #[serde(rename = "remote_task.ended")]
    RemoteTaskEnded(RemoteTaskEnded),
    /// See [`RemoteTaskMessageReceived`].
    #[serde(rename = "remote_task.message.received")]
    RemoteTaskMessageReceived(RemoteTaskMessageReceived),
    /// See [`RemoteTaskMessageSent`].
    #[serde(rename = "remote_task.message.sent")]
    RemoteTaskMessageSent(RemoteTaskMessageSent),
    /// See [`ProgramTaskCreated`].
    #[serde(rename = "program_task.created")]
    ProgramTaskCreated(ProgramTaskCreated),
    /// See [`ProgramTaskStarted`].
    #[serde(rename = "program_task.started")]
    ProgramTaskStarted(ProgramTaskStarted),
    /// See [`ProgramTaskEnded`].
    #[serde(rename = "program_task.ended")]
    ProgramTaskEnded(ProgramTaskEnded),
    /// See [`ProgramConversationOpened`].
    #[serde(rename = "program_task.conversation.opened")]
    ProgramConversationOpened(ProgramConversationOpened),
    /// See [`ProgramTaskPaused`].
    #[serde(rename = "program_task.paused")]
    ProgramTaskPaused(ProgramTaskPaused),
    /// See [`ProgramStepEnded`].
    #[serde(rename = "program_task.step.ended")]
    ProgramStepEnded(ProgramStepEnded),
    /// See [`ProgramSaid`].
    #[serde(rename = "program_task.said")]
    ProgramSaid(ProgramSaid),
    /// See [`ProgramPlanned`].
    #[serde(rename = "program_task.planned")]
    ProgramPlanned(ProgramPlanned),
    /// See [`ProgramReported`].
    #[serde(rename = "program_task.reported")]
    ProgramReported(ProgramReported),
    /// See [`ProgramTaskExtended`].
    #[serde(rename = "program_task.extended")]
    ProgramTaskExtended(ProgramTaskExtended),
    /// See [`ProgramPersonMessageRead`].
    #[serde(rename = "program_task.person_message.read")]
    ProgramPersonMessageRead(ProgramPersonMessageRead),
    /// See [`ProgramStepBegan`].
    #[serde(rename = "program_task.step.began")]
    ProgramStepBegan(ProgramStepBegan),
    /// See [`ProgramQuestionSettled`].
    #[serde(rename = "program_task.question.settled")]
    ProgramQuestionSettled(ProgramQuestionSettled),
    /// See [`ProgramMessageReceived`].
    #[serde(rename = "program_task.message.received")]
    ProgramMessageReceived(ProgramMessageReceived),
    /// See [`ProgramMessageSent`].
    #[serde(rename = "program_task.message.sent")]
    ProgramMessageSent(ProgramMessageSent),
    /// See [`ProgramPersonMessageSent`].
    #[serde(rename = "program_task.person_message.sent")]
    ProgramPersonMessageSent(ProgramPersonMessageSent),
    /// See [`CredentialBindingRecorded`].
    #[serde(rename = "credential.binding.recorded")]
    CredentialBindingRecorded(CredentialBindingRecorded),
    /// See [`CredentialBindingRevoked`].
    #[serde(rename = "credential.binding.revoked")]
    CredentialBindingRevoked(CredentialBindingRevoked),
    /// See [`InferenceModelRecorded`].
    #[serde(rename = "inference.model.recorded")]
    InferenceModelRecorded(InferenceModelRecorded),
    /// See [`InferenceDeploymentRecorded`].
    #[serde(rename = "inference.deployment.recorded")]
    InferenceDeploymentRecorded(InferenceDeploymentRecorded),
    /// See [`InferenceDeploymentUnavailable`].
    #[serde(rename = "inference.deployment.unavailable")]
    InferenceDeploymentUnavailable(InferenceDeploymentUnavailable),
    /// See [`InferenceCapabilityRecorded`].
    #[serde(rename = "inference.capability.recorded")]
    InferenceCapabilityRecorded(InferenceCapabilityRecorded),
    /// See [`InferenceCapabilityWithdrawn`].
    #[serde(rename = "inference.capability.withdrawn")]
    InferenceCapabilityWithdrawn(InferenceCapabilityWithdrawn),
    /// See [`DeploymentHealthChanged`].
    #[serde(rename = "inference.deployment.health.changed")]
    DeploymentHealthChanged(DeploymentHealthChanged),
    /// See [`InferenceWaiting`].
    #[serde(rename = "inference.waiting")]
    InferenceWaiting(InferenceWaiting),
    /// See [`InferenceRefused`].
    #[serde(rename = "inference.refused")]
    InferenceRefused(InferenceRefused),
    /// See [`InferenceNoted`].
    #[serde(rename = "inference.noted")]
    InferenceNoted(InferenceNoted),
    /// See [`RouteLeaseStarted`].
    #[serde(rename = "inference.route.lease.started")]
    RouteLeaseStarted(RouteLeaseStarted),
    /// See [`RouteLeaseEnded`].
    #[serde(rename = "inference.route.lease.ended")]
    RouteLeaseEnded(RouteLeaseEnded),
    /// See [`SessionRoutePinned`].
    #[serde(rename = "session.route.pinned")]
    SessionRoutePinned(SessionRoutePinned),
    /// See [`SessionRouteUnpinned`].
    #[serde(rename = "session.route.unpinned")]
    SessionRouteUnpinned(SessionRouteUnpinned),
    /// See [`SessionReasoningSet`].
    #[serde(rename = "session.reasoning.set")]
    SessionReasoningSet(SessionReasoningSet),
    /// See [`TurnMessageReceived`].
    #[serde(rename = "turn.message.received")]
    TurnMessageReceived(TurnMessageReceived),
    /// See [`TurnMessageHeard`].
    #[serde(rename = "turn.message.heard")]
    TurnMessageHeard(TurnMessageHeard),
    /// See [`TurnMessageWithdrawn`].
    #[serde(rename = "turn.message.withdrawn")]
    TurnMessageWithdrawn(TurnMessageWithdrawn),
    /// See [`BrowserStarted`].
    #[serde(rename = "browser.started")]
    BrowserStarted(BrowserStarted),
    /// See [`BrowserNavigated`].
    #[serde(rename = "browser.navigated")]
    BrowserNavigated(BrowserNavigated),
    /// See [`BrowserLoaded`].
    #[serde(rename = "browser.loaded")]
    BrowserLoaded(BrowserLoaded),
    /// See [`BrowserTakenOver`].
    #[serde(rename = "browser.taken_over")]
    BrowserTakenOver(BrowserTakenOver),
    /// See [`BrowserEnded`].
    #[serde(rename = "browser.ended")]
    BrowserEnded(BrowserEnded),
    /// See [`SessionSpeedSet`].
    #[serde(rename = "session.speed.set")]
    SessionSpeedSet(SessionSpeedSet),
    /// See [`SessionTitleSet`].
    #[serde(rename = "session.title.set")]
    SessionTitleSet(SessionTitleSet),
    /// See [`SessionPaused`].
    #[serde(rename = "session.paused")]
    SessionPaused(SessionPaused),
    /// See [`SessionResumed`].
    #[serde(rename = "session.resumed")]
    SessionResumed(SessionResumed),
    /// See [`SessionArchived`].
    #[serde(rename = "session.archived")]
    SessionArchived(SessionArchived),
    /// See [`SessionUnarchived`].
    #[serde(rename = "session.unarchived")]
    SessionUnarchived(SessionUnarchived),
    /// See [`SessionDeleted`].
    #[serde(rename = "session.deleted")]
    SessionDeleted(SessionDeleted),
    /// See [`RuntimeCheckpointCreated`].
    #[serde(rename = "runtime.checkpoint.created")]
    RuntimeCheckpointCreated(RuntimeCheckpointCreated),
    /// See [`PersonQuestionAsked`].
    #[serde(rename = "session.question.asked")]
    PersonQuestionAsked(PersonQuestionAsked),
    /// See [`PersonQuestionAnswered`].
    #[serde(rename = "session.question.answered")]
    PersonQuestionAnswered(PersonQuestionAnswered),
    /// See [`PersonQuestionWithdrawn`].
    #[serde(rename = "session.question.withdrawn")]
    PersonQuestionWithdrawn(PersonQuestionWithdrawn),
}

impl DomainEvent {
    /// An operation's ending other than its completion, as the operation,
    /// the status it ended in, and the host's words: `operation.failed`,
    /// `operation.cancelled` or `operation.unknown`.
    ///
    /// One reading for all three, so a reader that shows a call's result
    /// treats an ending written before the cancelled and unknown events
    /// existed, an `operation.failed` whose status is `CANCELLED` or
    /// `UNKNOWN`, as the same ending written now.
    #[must_use]
    pub fn operation_ending(&self) -> Option<(OperationId, OperationStatus, &str)> {
        match self {
            Self::OperationFailed(failed) => {
                Some((failed.operation_id, failed.status, failed.error.as_str()))
            }
            Self::OperationCancelled(cancelled) => Some((
                cancelled.operation_id,
                OperationStatus::Cancelled,
                cancelled.reason.as_str(),
            )),
            Self::OperationUnknown(unknown) => Some((
                unknown.operation_id,
                OperationStatus::Unknown,
                unknown.reason.as_str(),
            )),
            _ => None,
        }
    }

    /// The type name stored in the ledger's `type` column.
    ///
    /// # Panics
    ///
    /// Never in practice: every name below is a compile-time literal that
    /// satisfies [`EventType::new`], and `event_type_names_are_valid_and_unique`
    /// proves it for every variant.
    #[must_use]
    pub fn event_type(&self) -> EventType {
        EventType::new(self.type_name()).expect("built-in event type names are valid")
    }

    /// The type name as a `&'static str`.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::SessionCreated(_) => "session.created",
            Self::UserMessageReceived(_) => "session.user_message.received",
            Self::TurnStarted(_) => "turn.started",
            Self::ContextDemandPlanned(_) => "context.demand.planned",
            Self::RouteSelected(_) => "inference.route.selected",
            Self::ContextCompilationStarted(_) => "context.compilation.started",
            Self::ContextCompiled(_) => "context.compiled",
            Self::InferenceInvocationStarted(_) => "inference.invocation.started",
            Self::InferenceInvocationCompleted(_) => "inference.invocation.completed",
            Self::ToolCallRequested(_) => "tool.call.requested",
            Self::OperationAuthorized(_) => "operation.authorized",
            Self::OperationStarted(_) => "operation.started",
            Self::OperationCompleted(_) => "operation.completed",
            Self::OperationFailed(_) => "operation.failed",
            Self::OperationDispatched(_) => "operation.dispatched",
            Self::OperationCancelled(_) => "operation.cancelled",
            Self::OperationUnknown(_) => "operation.unknown",
            Self::OperationResolved(_) => "operation.resolved",
            Self::CapabilityGrantExpired(_) => "capability.grant.expired",
            Self::CapabilityGrantInvalidated(_) => "capability.grant.invalidated",
            Self::CapabilityGrantHeld(_) => "capability.grant.held",
            Self::CapabilityGrantReleased(_) => "capability.grant.released",
            Self::RecoveryStarted(_) => "recovery.started",
            Self::RecoveryCompleted(_) => "recovery.completed",
            Self::TaskStateUpdated(_) => "task.state.updated",
            Self::AssistantMessageCompleted(_) => "session.assistant_message.completed",
            Self::AssistantProgressRecorded(_) => "session.assistant_progress.recorded",
            Self::TurnCompleted(_) => "turn.completed",
            Self::CapabilityGrantIssued(_) => "capability.grant.issued",
            Self::CapabilityGrantConsumed(_) => "capability.grant.consumed",
            Self::CapabilityGrantRevoked(_) => "capability.grant.revoked",
            Self::PolicyRuleCreated(_) => "policy.rule.created",
            Self::ApprovalRequested(_) => "approval.requested",
            Self::ApprovalGranted(_) => "approval.granted",
            Self::ApprovalDenied(_) => "approval.denied",
            Self::ApprovalExpired(_) => "approval.expired",
            Self::ApprovalCancelled(_) => "approval.cancelled",
            Self::ApprovalPresented(_) => "approval.presented",
            Self::WorkspaceTrustGranted(_) => "workspace.trust.granted",
            Self::WorkspaceTrustRevoked(_) => "workspace.trust.revoked",
            Self::CapabilityDenied(_) => "capability.denied",
            Self::CapabilityApprovalRequired(_) => "capability.approval_required",
            Self::ProcessStarted(_) => "process.started",
            Self::ProcessEnded(_) => "process.ended",
            Self::SandboxDenied(_) => "sandbox.denied",
            Self::SandboxCoverChanged(_) => "sandbox.cover.changed",
            Self::SettingProposed(_) => "setting.proposed",
            Self::SettingBegun(_) => "setting.begun",
            Self::SettingStopped(_) => "setting.stopped",
            Self::SettingApplied(_) => "setting.applied",
            Self::SettingChecked(_) => "setting.checked",
            Self::SettingUndone(_) => "setting.undone",
            Self::SettingDismissed(_) => "setting.dismissed",
            Self::ProtectedPathAttempt(_) => "workspace.protected_path.attempted",
            Self::EgressDenied(_) => "egress.denied",
            Self::EgressUsed(_) => "egress.used",
            Self::SecretRevealRequested(_) => "secret.reveal.requested",
            Self::TaskDeliverableProduced(_) => "task.deliverable.produced",
            Self::InferenceOutputRejected(_) => "inference.output.rejected",
            Self::WorkspaceCreated(_) => "workspace.created",
            Self::WorkspaceEnded(_) => "workspace.ended",
            Self::ChangeSetCreated(_) => "changeset.created",
            Self::ChangeSetPublishStarted(_) => "changeset.publish.started",
            Self::ChangeSetPublished(_) => "changeset.published",
            Self::ChangeSetConflicted(_) => "changeset.conflicted",
            Self::ChangeSetRejected(_) => "changeset.rejected",
            Self::PolicyRuleRevoked(_) => "policy.rule.revoked",
            Self::TurnResumed(_) => "turn.resumed",
            Self::TurnWaiting(_) => "turn.waiting",
            Self::KernelStarted(_) => "kernel.started",
            Self::KernelEnded(_) => "kernel.ended",
            Self::KernelSnapshotCreated(_) => "kernel.snapshot.created",
            Self::KernelRestored(_) => "kernel.restored",
            Self::KernelNamespaceDiscarded(_) => "kernel.namespace.discarded",
            Self::KernelDisplayProduced(_) => "kernel.display.produced",
            Self::KernelEnvironmentRecorded(_) => "kernel.environment.recorded",
            Self::IntegrationSignedIn(_) => "integration.signed_in",
            Self::IntegrationSignedOut(_) => "integration.signed_out",
            Self::TaskTainted(_) => "task.tainted",
            Self::TaskContinuationHeld(_) => "task.continuation.held",
            Self::StoreRestored(_) => "store.restored",
            Self::WorkspaceInstructionAccepted(_) => "workspace.instruction.accepted",
            Self::WorkspaceInstructionChanged(_) => "workspace.instruction.changed",
            Self::IntegrationSignInRequested(_) => "integration.sign_in.requested",
            Self::IntegrationSignInDeclined(_) => "integration.sign_in.declined",
            Self::ArtifactCollected(_) => "artifact.collected",
            Self::IntegrationToolsAccepted(_) => "integration.tools.accepted",
            Self::IntegrationAccountChanged(_) => "integration.account_changed",
            Self::RestorePointTaken(_) => "workspace.restore_point.taken",
            Self::RestorePointClosed(_) => "workspace.restore_point.closed",
            Self::RestoreStarted(_) => "workspace.restore.started",
            Self::WorkspaceRestored(_) => "workspace.restored",
            Self::RestoreRolledBack(_) => "workspace.restore.rolled_back",
            Self::RestorePointsExpired(_) => "workspace.restore_point.expired",
            Self::MemoryProposalCreated(_) => "memory.proposal.created",
            Self::MemoryProposalRefused(_) => "memory.proposal.refused",
            Self::MemoryCurated(_) => "memory.curated",
            Self::MemoryCreated(_) => "memory.created",
            Self::MemoryEvidenceAdded(_) => "memory.evidence.added",
            Self::MemoryRelationAdded(_) => "memory.relation.added",
            Self::MemoryVerified(_) => "memory.verified",
            Self::MemoryRetracted(_) => "memory.retracted",
            Self::MemorySuperseded(_) => "memory.superseded",
            Self::MemoryExpired(_) => "memory.expired",
            Self::MemoryRetentionChanged(_) => "memory.retention.changed",
            Self::MemoryForgotten(_) => "memory.forgotten",
            Self::MemoryScopeQuestionRaised(_) => "memory.scope_question.raised",
            Self::MemoryScopeQuestionAnswered(_) => "memory.scope_question.answered",
            Self::MemoryScopeQuestionWithdrawn(_) => "memory.scope_question.withdrawn",
            Self::MemoryConsolidationStarted(_) => "memory.consolidation.started",
            Self::MemoryConsolidationCompleted(_) => "memory.consolidation.completed",
            Self::MemoryRecalled(_) => "memory.recalled",
            Self::EmbeddingSpaceCreated(_) => "memory.embedding_space.created",
            Self::MemoryIndexRebuilt(_) => "memory.index.rebuilt",
            Self::SessionClosed(_) => "session.closed",
            Self::ContextCheckpointCreated(_) => "context.checkpoint.created",
            Self::TaskCreated(_) => "task.created",
            Self::AgentAdmitted(_) => "agent.admitted",
            Self::AgentStarted(_) => "agent.started",
            Self::AgentEnded(_) => "agent.ended",
            Self::AgentResultRecorded(_) => "agent.result.recorded",
            Self::BudgetAllocated(_) => "budget.allocated",
            Self::BudgetReleased(_) => "budget.released",
            Self::WorkingMemoryItemCreated(_) => "working_memory.item.created",
            Self::WorkingMemoryItemExpired(_) => "working_memory.item.expired",
            Self::ChangeSetVerified(_) => "changeset.verified",
            Self::AgentMessageSent(_) => "agent.message.sent",
            Self::AgentMessageRead(_) => "agent.message.read",
            Self::ExtensionInstalled(_) => "extension.installed",
            Self::ExtensionEnabled(_) => "extension.enabled",
            Self::ExtensionDisabled(_) => "extension.disabled",
            Self::EditorServerForgotten(_) => "extension.editor_server.forgotten",
            Self::ExtensionPluginStarted(_) => "extension.plugin.started",
            Self::ExtensionPluginHealthChanged(_) => "extension.plugin.health_changed",
            Self::ExtensionPluginStopped(_) => "extension.plugin.stopped",
            Self::SkillActivated(_) => "skill.activated",
            Self::SkillReferenceLoaded(_) => "skill.reference.loaded",
            Self::IntegrationCatalogUpdated(_) => "integration.catalog.updated",
            Self::IntegrationCardRecorded(_) => "integration.card.recorded",
            Self::RemoteTaskCreated(_) => "remote_task.created",
            Self::RemoteTaskUpdated(_) => "remote_task.updated",
            Self::RemoteTaskEnded(_) => "remote_task.ended",
            Self::RemoteTaskMessageReceived(_) => "remote_task.message.received",
            Self::RemoteTaskMessageSent(_) => "remote_task.message.sent",
            Self::ProgramTaskCreated(_) => "program_task.created",
            Self::ProgramTaskStarted(_) => "program_task.started",
            Self::ProgramTaskEnded(_) => "program_task.ended",
            Self::ProgramConversationOpened(_) => "program_task.conversation.opened",
            Self::ProgramTaskPaused(_) => "program_task.paused",
            Self::ProgramStepEnded(_) => "program_task.step.ended",
            Self::ProgramSaid(_) => "program_task.said",
            Self::ProgramPlanned(_) => "program_task.planned",
            Self::ProgramReported(_) => "program_task.reported",
            Self::ProgramTaskExtended(_) => "program_task.extended",
            Self::ProgramPersonMessageRead(_) => "program_task.person_message.read",
            Self::ProgramStepBegan(_) => "program_task.step.began",
            Self::ProgramQuestionSettled(_) => "program_task.question.settled",
            Self::ProgramMessageReceived(_) => "program_task.message.received",
            Self::ProgramMessageSent(_) => "program_task.message.sent",
            Self::ProgramPersonMessageSent(_) => "program_task.person_message.sent",
            Self::CredentialBindingRecorded(_) => "credential.binding.recorded",
            Self::CredentialBindingRevoked(_) => "credential.binding.revoked",
            Self::InferenceModelRecorded(_) => "inference.model.recorded",
            Self::InferenceDeploymentRecorded(_) => "inference.deployment.recorded",
            Self::InferenceDeploymentUnavailable(_) => "inference.deployment.unavailable",
            Self::InferenceCapabilityRecorded(_) => "inference.capability.recorded",
            Self::InferenceCapabilityWithdrawn(_) => "inference.capability.withdrawn",
            Self::DeploymentHealthChanged(_) => "inference.deployment.health.changed",
            Self::InferenceWaiting(_) => "inference.waiting",
            Self::InferenceRefused(_) => "inference.refused",
            Self::InferenceNoted(_) => "inference.noted",
            Self::RouteLeaseStarted(_) => "inference.route.lease.started",
            Self::RouteLeaseEnded(_) => "inference.route.lease.ended",
            Self::SessionRoutePinned(_) => "session.route.pinned",
            Self::SessionRouteUnpinned(_) => "session.route.unpinned",
            Self::SessionReasoningSet(_) => "session.reasoning.set",
            Self::SessionSpeedSet(_) => "session.speed.set",
            Self::SessionTitleSet(_) => "session.title.set",
            Self::TurnMessageReceived(_) => "turn.message.received",
            Self::TurnMessageHeard(_) => "turn.message.heard",
            Self::TurnMessageWithdrawn(_) => "turn.message.withdrawn",
            Self::BrowserStarted(_) => "browser.started",
            Self::BrowserNavigated(_) => "browser.navigated",
            Self::BrowserLoaded(_) => "browser.loaded",
            Self::BrowserTakenOver(_) => "browser.taken_over",
            Self::BrowserEnded(_) => "browser.ended",
            Self::SessionPaused(_) => "session.paused",
            Self::SessionResumed(_) => "session.resumed",
            Self::SessionArchived(_) => "session.archived",
            Self::SessionUnarchived(_) => "session.unarchived",
            Self::SessionDeleted(_) => "session.deleted",
            Self::RuntimeCheckpointCreated(_) => "runtime.checkpoint.created",
            Self::PersonQuestionAsked(_) => "session.question.asked",
            Self::PersonQuestionAnswered(_) => "session.question.answered",
            Self::PersonQuestionWithdrawn(_) => "session.question.withdrawn",
        }
    }

    /// This payload's current schema version.
    ///
    /// Versions advance per event type, independently of the database schema.
    /// Every type is at v1.
    #[must_use]
    pub const fn schema_version(&self) -> SchemaVersion {
        SchemaVersion::V1
    }

    /// What a person said, where this records that: a message that starts a turn, or one said
    /// to a turn as it worked.
    #[must_use]
    pub const fn said_by_the_person(&self) -> Option<&UserMessageReceived> {
        match self {
            Self::UserMessageReceived(message) => Some(message),
            Self::TurnMessageReceived(said) => Some(&said.message),
            _ => None,
        }
    }

    /// Why this payload names the artifacts it does, for one whose writer did not say.
    #[must_use]
    pub const fn role_of_its_artifacts(&self) -> crate::artifact::ArtifactRole {
        match self {
            Self::ApprovalRequested(_)
            | Self::SettingProposed(_)
            | Self::SettingBegun(_)
            | Self::SettingApplied(_) => crate::artifact::ArtifactRole::ForItsPerson,
            _ => crate::artifact::ArtifactRole::FullReport,
        }
    }

    /// The artifacts this payload's content lives in, if any.
    ///
    /// Used to check that an event's declared `artifact_refs` cover everything
    /// its payload points at.
    #[must_use]
    pub fn referenced_artifacts(&self) -> Vec<ArtifactId> {
        let content = match self {
            // The message's own content, and each attachment's.
            Self::UserMessageReceived(e) => return e.artifacts(),
            Self::TurnMessageReceived(e) => return e.message.artifacts(),
            Self::PersonQuestionAnswered(e) => {
                return e.files.iter().map(|file| file.artifact_id).collect();
            }
            Self::AssistantMessageCompleted(e) => Some(&e.content),
            Self::AssistantProgressRecorded(e) => Some(&e.content),
            Self::ToolCallRequested(e) => Some(&e.arguments),
            Self::OperationCompleted(e) => Some(&e.observation),
            // Not content, but artifacts all the same: the event that names
            // them must declare them, like any other reference.
            Self::ProcessEnded(e) => {
                return e
                    .stdout_artifact_id
                    .into_iter()
                    .chain(e.stderr_artifact_id)
                    .collect();
            }
            // A verdict's evidence names its runs' output, as their ends do.
            Self::ChangeSetVerified(e) => {
                return e
                    .evidence
                    .iter()
                    .flat_map(crate::workspace::VerificationEvidence::artifacts)
                    .collect();
            }
            Self::TaskDeliverableProduced(e) => return vec![e.deliverable_ref],
            Self::SettingProposed(e) => return vec![e.change_ref],
            Self::ApprovalRequested(e) => {
                let change = e.change.as_ref();
                return change
                    .and_then(|change| change.diff_artifact_id)
                    .into_iter()
                    .collect();
            }
            Self::SettingApplied(e) => return vec![e.undo_ref],
            Self::SettingBegun(e) => return vec![e.plan_ref],
            Self::InferenceOutputRejected(e) => return e.raw_value_ref.into_iter().collect(),
            Self::WorkspaceCreated(e) => return e.base_manifest_artifact_id.into_iter().collect(),
            Self::KernelSnapshotCreated(e) => return vec![e.artifact_id],
            Self::KernelDisplayProduced(e) => {
                return e.representations.iter().map(|r| r.artifact_id).collect();
            }
            Self::KernelEnvironmentRecorded(e) => return e.lock_artifact_id.into_iter().collect(),
            Self::IntegrationCardRecorded(e) => return vec![e.card.artifact_id],
            Self::RemoteTaskEnded(e) => return e.artifacts.clone(),
            Self::MemoryProposalCreated(e) => return vec![e.body_artifact_id],
            Self::MemoryCreated(e) => return vec![e.body_artifact_id],
            Self::ContextCheckpointCreated(e) => return vec![e.body_artifact_id],
            Self::RuntimeCheckpointCreated(e) => {
                return e.task_state_artifact.into_iter().collect();
            }
            Self::AgentResultRecorded(e) => return vec![e.artifact_id],
            Self::ProgramSaid(e) => Some(&e.content),
            Self::ProgramPersonMessageSent(e) => Some(&e.content),
            Self::ProgramReported(e) => return vec![e.artifact_id],
            Self::WorkingMemoryItemCreated(e) => return vec![e.content_artifact_id],
            Self::AgentMessageSent(e) => {
                return e
                    .references
                    .iter()
                    .filter_map(|reference| match reference {
                        crate::agent::MessageReference::Artifact(id) => Some(*id),
                        _ => None,
                    })
                    .collect();
            }
            Self::MemoryRecalled(e) => return e.candidates_artifact_id.into_iter().collect(),
            Self::ChangeSetCreated(e) => {
                return std::iter::once(e.diff_artifact_id)
                    .chain(e.test_artifact_ids.iter().copied())
                    .collect();
            }
            // A restore's plan and its difference, the two artifacts undo
            // stores, each named by its event and so kept by the reference
            // walk.
            Self::RestoreStarted(e) => return vec![e.plan_artifact_id],
            Self::WorkspaceRestored(e) => return e.diff_artifact_id.into_iter().collect(),
            _ => None,
        };
        content
            .and_then(ContentRef::artifact_id)
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::EvidenceAuthority;
    use crate::ids::{
        EmbeddingSpaceId, MemoryCurationId, MemoryId, MemoryProposalId, MemoryScopeQuestionId,
    };
    use crate::memory::{
        CurationAction, CuratorKind, Currency, EmbeddingSource, MemoryCreator, MemoryRelationKind,
        MemoryScope, MemoryType, ProposalStatus, Proposer, RetentionTier, ScopeAnswer,
        UnitInterval, Veracity,
    };

    fn all_variants() -> Vec<DomainEvent> {
        vec![
            DomainEvent::SessionCreated(SessionCreated {
                session_id: SessionId::generate(),
                principal_id: PrincipalId::generate(),
                parent_session_id: None,
                fork_cursor: None,
            }),
            DomainEvent::UserMessageReceived(UserMessageReceived {
                files: Vec::new(),
                integration_prompt: Some(crate::extension::IntegrationPromptInvocation {
                    integration_id: crate::ids::ExtensionId::generate(),
                    prompt: "triage".into(),
                    arguments: [("issue".to_owned(), "42".to_owned())].into(),
                }),
                integration_prompt_answer: Some(IntegrationPromptAnswer {
                    content: ContentRef::artifact(ArtifactId::generate(), "[message 1, user]")
                        .unwrap(),
                    media: vec![ArtifactId::generate()],
                    messages: 1,
                }),
                content: ContentRef::inline("hi").unwrap(),
                attachments: Vec::new(),
            }),
            DomainEvent::TurnStarted(TurnStarted {
                turn_id: TurnId::generate(),
                trigger_event_id: EventId::generate(),
                intent: None,
                budget_id: None,
            }),
            DomainEvent::ContextDemandPlanned(ContextDemandPlanned {
                context_demand_id: ContextDemandId::generate(),
                estimated_mandatory_tokens: 1,
                estimated_desired_tokens: 2,
                expected_output_tokens: 3,
            }),
            DomainEvent::RouteSelected(RouteSelected {
                route_decision_id: RouteDecisionId::generate(),
                inference_intent_id: InferenceIntentId::generate(),
                selected_model_id: ModelId::generate(),
                selected_deployment_id: DeploymentId::generate(),
                reasoning_effort: ReasoningIntensity::Medium,
                reasoning_asked: Some(ReasoningIntensity::High),
            }),
            DomainEvent::ContextCompilationStarted(ContextCompilationStarted {
                context_demand_id: ContextDemandId::generate(),
                route_decision_id: RouteDecisionId::generate(),
            }),
            DomainEvent::ContextCompiled(ContextCompiled {
                context_manifest_id: ContextManifestId::generate(),
                selected_fragment_count: 4,
                excluded_candidate_count: 2,
                input_budget: 1000,
                output_reserve: 500,
            }),
            DomainEvent::InferenceInvocationStarted(InferenceInvocationStarted {
                invocation_id: InvocationId::generate(),
                route_decision_id: RouteDecisionId::generate(),
                context_manifest_id: ContextManifestId::generate(),
                attempt_index: 1,
                retry_of_invocation_id: None,
                continues_invocation_id: None,
                retry_reason: None,
                admitted: None,
            }),
            DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                invocation_id: InvocationId::generate(),
                finish_reason: FinishReason::Stop,
                usage: Usage::default(),
                structured_output_mechanism: None,
                error_class: None,
                reasoning_carried: None,
                billing: None,
                goes_on: false,
            }),
            DomainEvent::ToolCallRequested(ToolCallRequested {
                operation_id: OperationId::generate(),
                tool_name: "inspect.file".into(),
                arguments: ContentRef::inline("{}").unwrap(),
                place: None,
            }),
            DomainEvent::OperationStarted(OperationStarted {
                operation_id: OperationId::generate(),
                kind: "workspace.read".into(),
                recovery_strategy: RecoveryStrategy::SafeRetry,
            }),
            DomainEvent::OperationCompleted(OperationCompleted {
                operation_id: OperationId::generate(),
                observation: ContentRef::inline("ok").unwrap(),
                sources: Vec::new(),
                evidence_authority: None,
            }),
            DomainEvent::OperationFailed(OperationFailed {
                operation_id: OperationId::generate(),
                status: OperationStatus::Unknown,
                error: "connection reset before confirmation".into(),
            }),
            DomainEvent::TaskStateUpdated(TaskStateUpdated {
                task_id: TaskId::generate(),
                status: TaskStatus::Running,
                version: 2,
                changed: vec![TaskStateField::Status, TaskStateField::Current],
            }),
            DomainEvent::AssistantMessageCompleted(AssistantMessageCompleted {
                content: ContentRef::inline("done").unwrap(),
                cut_off: true,
                cut_by: None,
                citations: Vec::new(),
                progress_of: None,
            }),
            DomainEvent::TurnCompleted(TurnCompleted {
                turn_id: TurnId::generate(),
                status: TurnStatus::Failed,
                outcome: LoopOutcome::Failed,
                ending: Some(crate::session::TurnEnding {
                    detail: "the provider failed on box (127.0.0.1): connection refused".into(),
                    attempts: vec![crate::session::TurnAttempt::new(
                        crate::ids::DeploymentId::generate(),
                        "box",
                        Some("127.0.0.1"),
                        crate::inference::RetryReason::Network,
                        Some("connection refused"),
                    )],
                    host_last_alive_at: None,
                    bound: None,
                }),
                usage: Some(crate::session::TurnUsage {
                    input_tokens: 12_300,
                    output_tokens: 1_100,
                    reasoning_tokens: None,
                    thinking_tokens: None,
                    cached_input_tokens: Some(8_000),
                    cache_write_tokens: None,
                    cost_micros: None,
                    priced: crate::session::Priced::Unpriced,
                    invocations: 2,
                    context: Some(crate::session::ContextFill {
                        input_tokens: 68_000,
                        context_limit: 200_000,
                    }),
                }),
            }),
            DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued {
                grant_id: GrantId::generate(),
                principal_id: PrincipalId::generate(),
                subject: GrantSubject::Agent(AgentId::generate()),
                capability: "filesystem.read".parse().unwrap(),
                resource_scope: ResourceScope::Task {
                    task_id: TaskId::generate(),
                },
                constraints: GrantConstraints::default(),
                issued_by: GrantIssuer::Approval {
                    approval_id: ApprovalRequestId::generate(),
                },
                reason: "allowed once by the user".into(),
                parent_grant_id: None,
                lifetime: GrantLifetime::OneUse,
                delegation_policy: DelegationPolicy::default(),
                expires_at: None,
                held_for_operation_id: Some(OperationId::generate()),
            }),
            DomainEvent::CapabilityGrantConsumed(CapabilityGrantConsumed {
                grant_id: GrantId::generate(),
            }),
            DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                grant_id: GrantId::generate(),
                reason: "task cancelled".into(),
            }),
            DomainEvent::PolicyRuleCreated(PolicyRuleCreated {
                rule_id: PolicyRuleId::generate(),
                scope: PolicyScope::Global,
                effect: PolicyEffect::Deny,
                matcher: PolicyMatcher::Capability {
                    capability: "network.connect".parse().unwrap(),
                    resource: crate::capability::ResourceMatch::Any,
                },
                constraints: GrantConstraints::default(),
                source: PolicyLayer::User,
                priority: 0,
                trusted: true,
                approved_by: None,
                provenance: None,
            }),
            DomainEvent::ApprovalRequested(ApprovalRequested {
                approval_id: ApprovalRequestId::generate(),
                principal_id: PrincipalId::generate(),
                requesting_agent_id: AgentId::generate(),
                task_id: TaskId::generate(),
                operation_id: Some(OperationId::generate()),
                capability: "network.connect".parse().unwrap(),
                resource_scope: ResourceScope::Task {
                    task_id: TaskId::generate(),
                },
                reason: "cargo fetch wants crates.io".into(),
                risk: ApprovalRisk::Medium,
                expires_at: Some(Timestamp::UNIX_EPOCH),
                extension_id: None,
                taint: Some(crate::task::TaintKind::PrivateData),
                change: None,
            }),
            DomainEvent::ApprovalGranted(ApprovalGranted {
                approval_id: ApprovalRequestId::generate(),
                resolution: ApprovalResolution::AllowedOnce,
                resolved_by: Some(PrincipalId::generate()),
                resolved_via: None,
            }),
            DomainEvent::ApprovalDenied(ApprovalDenied {
                approval_id: ApprovalRequestId::generate(),
                resolved_by: None,
                resolved_via: None,
            }),
            DomainEvent::ApprovalExpired(ApprovalExpired {
                approval_id: ApprovalRequestId::generate(),
            }),
            DomainEvent::ApprovalPresented(ApprovalPresented {
                approval_id: ApprovalRequestId::generate(),
                presented_via: Some("oath acp".into()),
            }),
            DomainEvent::ApprovalCancelled(ApprovalCancelled {
                approval_id: ApprovalRequestId::generate(),
            }),
            DomainEvent::WorkspaceTrustGranted(WorkspaceTrustGranted {
                trust_id: WorkspaceTrustId::generate(),
                subject: WorkspaceTrustSubject::repository_path("/home/user/project").unwrap(),
                granted_by: PrincipalId::generate(),
            }),
            DomainEvent::WorkspaceTrustRevoked(WorkspaceTrustRevoked {
                trust_id: WorkspaceTrustId::generate(),
            }),
            DomainEvent::CapabilityDenied(CapabilityDenied {
                agent_id: AgentId::generate(),
                task_id: TaskId::generate(),
                capability: "filesystem.write".parse().unwrap(),
                resource_scope: ResourceScope::Task {
                    task_id: TaskId::generate(),
                },
                reason: DenialReason::PolicyDenied {
                    rule_id: PolicyRuleId::generate(),
                },
                operation_id: None,
            }),
            DomainEvent::CapabilityApprovalRequired(CapabilityApprovalRequired {
                agent_id: AgentId::generate(),
                task_id: TaskId::generate(),
                capability: "filesystem.write".parse().unwrap(),
                resource_scope: ResourceScope::Task {
                    task_id: TaskId::generate(),
                },
                rule_id: PolicyRuleId::generate(),
                operation_id: None,
            }),
            DomainEvent::OperationAuthorized(OperationAuthorized {
                operation_id: OperationId::generate(),
                capabilities: vec!["process.exec".parse().unwrap()],
                grant_ids: vec![GrantId::generate()],
            }),
            DomainEvent::ProcessStarted(ProcessStarted {
                applied_syscall_filter: None,
                process_id: ProcessId::generate(),
                sandbox_id: SandboxId::generate(),
                backend: SandboxBackendKind::Bubblewrap,
                spec_digest: digest(),
                command: CommandLine {
                    program: "cargo".into(),
                    args: vec!["test".into()],
                },
                lifecycle_class: ProcessLifecycleClass::Attached,
                operation_id: Some(OperationId::generate()),
            }),
            DomainEvent::ProcessEnded(ProcessEnded {
                by_person: false,
                limit_reached: None,
                process_id: ProcessId::generate(),
                status: ProcessStatus::Exited,
                exit_code: Some(0),
                stdout_artifact_id: Some(ArtifactId::generate()),
                stderr_artifact_id: None,
            }),
            DomainEvent::SandboxDenied(SandboxDenied {
                agent_id: Some(AgentId::generate()),
                task_id: Some(TaskId::generate()),
                backend: SandboxBackendKind::Bubblewrap,
                reason: SandboxDenialReason::BackendUnavailable,
                spec_digest: None,
                operation_id: Some(OperationId::generate()),
                extension_id: None,
                plugin_instance_id: None,
            }),
            DomainEvent::SandboxCoverChanged(SandboxCoverChanged {
                process_id: ProcessId::generate(),
                operation_id: Some(OperationId::generate()),
                command: "npm run dev".into(),
                outcome: CoverOutcome::LaidAgain,
                covers: vec![CoverChange {
                    path: ".env".into(),
                    kind: CoverKind::Secret,
                }],
                count: 1,
                exposed_micros: 120,
                paused_micros: 6_000,
                reason: None,
                kept_in: None,
            }),
            DomainEvent::SettingProposed(SettingProposed {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                agent_id: AgentId::generate(),
                keys: vec!["shell.theme".into()],
                reach: crate::setting::SettingReach::FromNowOn,
                needs: crate::setting::SettingNeeds::Yes,
                change_ref: ArtifactId::generate(),
                shown: ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![0; 32])
                    .unwrap(),
            }),
            DomainEvent::SettingBegun(SettingBegun {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                doing: crate::setting::SettingDoing::Applying,
                plan_ref: ArtifactId::generate(),
            }),
            DomainEvent::SettingStopped(SettingStopped {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                doing: crate::setting::SettingDoing::Undoing,
            }),
            DomainEvent::SettingApplied(SettingApplied {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                keys: vec!["shell.theme".into()],
                by: crate::setting::SettingAct::Yes,
                via: Some("oath shell".into()),
                files: vec![SettingFileWritten {
                    name: "config.toml".into(),
                    before: None,
                    after: Some(
                        ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![1; 32])
                            .unwrap(),
                    ),
                }],
                undo_ref: ArtifactId::generate(),
                taken_up: true,
            }),
            DomainEvent::SettingChecked(SettingChecked {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                deployment: "ollama".into(),
                answered: true,
            }),
            DomainEvent::SettingUndone(SettingUndone {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                keys: vec!["shell.theme".into()],
                via: None,
                files: Vec::new(),
                taken_up: false,
            }),
            DomainEvent::SettingDismissed(SettingDismissed {
                proposal_id: SettingProposalId::generate(),
                number: 3,
                why: crate::setting::SettingDismissal::SaidNo,
            }),
            DomainEvent::TaskDeliverableProduced(TaskDeliverableProduced {
                task_id: TaskId::generate(),
                invocation_id: InvocationId::generate(),
                mechanism: StructuredOutputMechanism::ProviderConstrained,
                deliverable_ref: ArtifactId::generate(),
            }),
            DomainEvent::InferenceOutputRejected(InferenceOutputRejected {
                invocation_id: InvocationId::generate(),
                reason: OutputRejectionReason::ValueRejected,
                detail: "/count: expected integer".into(),
                raw_value_ref: Some(ArtifactId::generate()),
            }),
            DomainEvent::WorkspaceCreated(WorkspaceCreated {
                workspace_id: WorkspaceId::generate(),
                backend: WorkspaceBackendKind::Copy,
                mode: WorkspaceMode::OverlayRw,
                host_path: None,
                parent_workspace_id: Some(WorkspaceId::generate()),
                base_ref: Some(digest().to_string()),
                base_manifest_artifact_id: Some(ArtifactId::generate()),
                owner_agent_id: None,
            }),
            DomainEvent::WorkspaceEnded(WorkspaceEnded {
                workspace_id: WorkspaceId::generate(),
                status: WorkspaceStatus::Discarded,
                reason: "discarded by its owner".into(),
            }),
            DomainEvent::ChangeSetCreated(ChangeSetCreated {
                changeset_id: ChangeSetId::generate(),
                source_workspace_id: WorkspaceId::generate(),
                target_workspace_id: WorkspaceId::generate(),
                base_ref: digest().to_string(),
                added: 1,
                modified: 2,
                deleted: 0,
                diff_artifact_id: ArtifactId::generate(),
                test_artifact_ids: vec![ArtifactId::generate()],
                excluded: 0,
            }),
            DomainEvent::ChangeSetPublishStarted(ChangeSetPublishStarted {
                changeset_id: ChangeSetId::generate(),
                journal_id: PublishJournalId::generate(),
                operation_id: OperationId::generate(),
            }),
            DomainEvent::ChangeSetPublished(ChangeSetPublished {
                changeset_id: ChangeSetId::generate(),
                journal_id: PublishJournalId::generate(),
            }),
            DomainEvent::ChangeSetConflicted(ChangeSetConflicted::new(
                ChangeSetId::generate(),
                None,
                &["src/main.rs".to_owned()],
            )),
            DomainEvent::ChangeSetRejected(ChangeSetRejected {
                changeset_id: ChangeSetId::generate(),
                reason: "superseded".into(),
            }),
            DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                rule_id: PolicyRuleId::generate(),
                reason: "no longer in /etc/oath/policies/base.toml".into(),
            }),
            DomainEvent::TurnResumed(TurnResumed {
                turn_id: TurnId::generate(),
            }),
            DomainEvent::TurnWaiting(TurnWaiting {
                integration_id: Some(crate::ids::ExtensionId::generate()),
                paused: false,
                process_ids: Vec::new(),
                question_id: None,
                message_id: None,
                agent_ids: Vec::new(),
                remote_task_ids: Vec::new(),
                program_task_ids: Vec::new(),
                turn_id: TurnId::generate(),
                approval_ids: vec![ApprovalRequestId::generate()],
            }),
            DomainEvent::KernelStarted(KernelStarted {
                kernel_id: KernelId::generate(),
                session_id: SessionId::generate(),
                agent_id: AgentId::generate(),
                workspace_id: WorkspaceId::generate(),
                process_id: ProcessId::generate(),
                runtime_id: "blake3:00".into(),
                runtime_version: "3.13.7".into(),
                package_fingerprint: "blake3:11".into(),
                protocol_version: "1.0".into(),
            }),
            DomainEvent::KernelEnded(KernelEnded::new(
                KernelId::generate(),
                KernelEndReason::Crashed,
            )),
            DomainEvent::KernelSnapshotCreated(KernelSnapshotCreated {
                snapshot_id: KernelSnapshotId::generate(),
                kernel_id: KernelId::generate(),
                artifact_id: ArtifactId::generate(),
                variables: vec!["x".into()],
                variable_count: 1,
                skipped: Vec::new(),
                skipped_count: 0,
            }),
            DomainEvent::KernelRestored(KernelRestored::new(
                KernelId::generate(),
                KernelSnapshotId::generate(),
                &["x".to_owned()],
                &[],
            )),
            DomainEvent::MemoryProposalCreated(MemoryProposalCreated {
                proposal_id: MemoryProposalId::generate(),
                proposed_by: Proposer::Agent,
                proposed_type: MemoryType::Hypothesis,
                authority: EvidenceAuthority::AgentInference,
                body_artifact_id: ArtifactId::generate(),
                source_events: vec![EventId::generate()],
                proposed_scope: Some(MemoryScope::global()),
            }),
            DomainEvent::MemoryProposalRefused(MemoryProposalRefused {
                proposed_by: Proposer::Agent,
                reason: "holds credential material".into(),
            }),
            DomainEvent::MemoryCurated(MemoryCurated {
                curation_id: MemoryCurationId::generate(),
                proposal_id: MemoryProposalId::generate(),
                action: CurationAction::KeepShadow,
                curator: CuratorKind::Rules,
                curator_version: "rules/1".into(),
                memory_id: None,
                proposal_status: ProposalStatus::Shadow,
                reason: "an inference, uncorroborated".into(),
            }),
            DomainEvent::MemoryCreated(MemoryCreated {
                memory_id: MemoryId::generate(),
                r#type: MemoryType::Decision,
                authority: EvidenceAuthority::UserExplicit,
                veracity: Veracity::Verified,
                currency: Currency::Active,
                retention_tier: RetentionTier::Durable,
                importance: UnitInterval::ONE,
                confidence: UnitInterval::ONE,
                retrieval_priority: UnitInterval::ONE,
                scope: MemoryScope::global(),
                created_by: MemoryCreator::Person,
                curator_version: None,
                valid_from: None,
                valid_until: None,
                body_artifact_id: ArtifactId::generate(),
                evidence: Vec::new(),
                embedding_space_id: None,
            }),
            DomainEvent::MemoryEvidenceAdded(MemoryEvidenceAdded {
                memory_id: MemoryId::generate(),
                evidence: Vec::new(),
                confidence: UnitInterval::ONE,
            }),
            DomainEvent::MemoryRelationAdded(MemoryRelationAdded {
                source_memory_id: MemoryId::generate(),
                relation: MemoryRelationKind::Supersedes,
                target_memory_id: MemoryId::generate(),
            }),
            DomainEvent::MemoryVerified(MemoryVerified {
                memory_id: MemoryId::generate(),
            }),
            DomainEvent::MemoryRetracted(MemoryRetracted {
                memory_id: MemoryId::generate(),
            }),
            DomainEvent::MemorySuperseded(MemorySuperseded {
                memory_id: MemoryId::generate(),
                superseded_by: MemoryId::generate(),
                valid_until: Timestamp::UNIX_EPOCH,
            }),
            DomainEvent::MemoryExpired(MemoryExpired {
                memory_id: MemoryId::generate(),
            }),
            DomainEvent::MemoryRetentionChanged(MemoryRetentionChanged {
                memory_id: MemoryId::generate(),
                retention_tier: RetentionTier::Pinned,
                importance: UnitInterval::ONE,
            }),
            DomainEvent::MemoryForgotten(MemoryForgotten {
                memory_id: Some(MemoryId::generate()),
                proposal_ids: vec![MemoryProposalId::generate()],
            }),
            DomainEvent::MemoryScopeQuestionRaised(MemoryScopeQuestionRaised {
                question_id: MemoryScopeQuestionId::generate(),
                proposal_id: MemoryProposalId::generate(),
                session_id: SessionId::generate(),
            }),
            DomainEvent::MemoryScopeQuestionAnswered(MemoryScopeQuestionAnswered {
                question_id: MemoryScopeQuestionId::generate(),
                answer: ScopeAnswer::Project,
            }),
            DomainEvent::MemoryScopeQuestionWithdrawn(MemoryScopeQuestionWithdrawn {
                question_id: MemoryScopeQuestionId::generate(),
            }),
            DomainEvent::MemoryConsolidationStarted(MemoryConsolidationStarted {
                session_id: SessionId::generate(),
                first_event_id: EventId::generate(),
                last_event_id: EventId::generate(),
            }),
            DomainEvent::MemoryConsolidationCompleted(MemoryConsolidationCompleted {
                session_id: SessionId::generate(),
                last_event_id: EventId::generate(),
                episode_id: None,
                proposals_decided: 0,
                duplicates_merged: 0,
                memories_expired: 0,
            }),
            DomainEvent::MemoryRecalled(MemoryRecalled {
                path: RecallPath::Proactive,
                selected: vec![MemoryId::generate()],
                shadow_selected: Vec::new(),
                channels: vec![RecallChannel::Exact, RecallChannel::Lexical],
                failed_channels: Vec::new(),
                candidates_artifact_id: Some(ArtifactId::generate()),
                embedding_space_id: None,
                failure: None,
            }),
            DomainEvent::EmbeddingSpaceCreated(EmbeddingSpaceCreated {
                space_id: EmbeddingSpaceId::generate(),
                source: EmbeddingSource::Local,
                model: "all-MiniLM-L6-v2".into(),
                deployment: "local".into(),
                dimensions: 384,
            }),
            DomainEvent::MemoryIndexRebuilt(MemoryIndexRebuilt {
                space_id: EmbeddingSpaceId::generate(),
                vectors: 0,
            }),
            DomainEvent::SessionClosed(SessionClosed {
                session_id: SessionId::generate(),
            }),
            DomainEvent::ContextCheckpointCreated(ContextCheckpointCreated {
                checkpoint_id: ContextCheckpointId::generate(),
                sequence: 1,
                covered_through_event_id: EventId::generate(),
                body_artifact_id: ArtifactId::generate(),
            }),
            DomainEvent::TaskCreated(TaskCreated {
                forked_from_task_id: None,
                continues_task_id: None,
                task_id: crate::ids::TaskId::generate(),
                parent_task_id: Some(crate::ids::TaskId::generate()),
                assigned_agent_id: Some(crate::ids::AgentId::generate()),
            }),
            DomainEvent::AgentAdmitted(AgentAdmitted {
                restart_of: None,
                agent_id: crate::ids::AgentId::generate(),
                profile_id: crate::ids::AgentProfileId::generate(),
                task_id: crate::ids::TaskId::generate(),
                parent_agent_id: Some(crate::ids::AgentId::generate()),
                root_agent_id: crate::ids::AgentId::generate(),
                depth: 1,
                budget_id: Some(crate::ids::BudgetId::generate()),
                workspace_id: Some(WorkspaceId::generate()),
            }),
            DomainEvent::AgentStarted(AgentStarted {
                agent_id: crate::ids::AgentId::generate(),
                turn_id: TurnId::generate(),
            }),
            DomainEvent::AgentEnded(AgentEnded {
                agent_id: crate::ids::AgentId::generate(),
                status: crate::agent::AgentResultStatus::Completed,
            }),
            DomainEvent::AgentResultRecorded(AgentResultRecorded {
                result_id: crate::ids::AgentResultId::generate(),
                agent_id: Some(crate::ids::AgentId::generate()),
                remote_task_id: None,
                program_task_id: None,
                task_id: crate::ids::TaskId::generate(),
                status: crate::agent::AgentResultStatus::Failed,
                artifact_id: ArtifactId::generate(),
            }),
            DomainEvent::BudgetAllocated(BudgetAllocated {
                budget_id: crate::ids::BudgetId::generate(),
                owner: crate::budget::BudgetOwner::Agent(crate::ids::AgentId::generate()),
                parent_budget_id: Some(crate::ids::BudgetId::generate()),
                limits: crate::budget::ResourceLimits::default(),
            }),
            DomainEvent::BudgetReleased(BudgetReleased {
                budget_id: crate::ids::BudgetId::generate(),
                spent: crate::agent::AgentUsage::default(),
            }),
            DomainEvent::WorkingMemoryItemCreated(WorkingMemoryItemCreated {
                item_id: crate::ids::WorkingMemoryItemId::generate(),
                agent_id: crate::ids::AgentId::generate(),
                task_id: crate::ids::TaskId::generate(),
                kind: crate::memory::WorkingMemoryKind::TentativeHypothesis,
                content_artifact_id: ArtifactId::generate(),
            }),
            DomainEvent::WorkingMemoryItemExpired(WorkingMemoryItemExpired {
                item_id: crate::ids::WorkingMemoryItemId::generate(),
            }),
            DomainEvent::ChangeSetVerified(ChangeSetVerified {
                verification_id: crate::ids::ChangeSetVerificationId::generate(),
                changeset_id: ChangeSetId::generate(),
                verifier_agent_id: AgentId::generate(),
                program_task_id: None,
                result_id: crate::ids::AgentResultId::generate(),
                verdict: crate::workspace::Verdict::Pass,
                target_revision: digest().to_string(),
                evidence: vec![crate::workspace::VerificationEvidence {
                    check: 0,
                    operation_id: crate::ids::OperationId::generate(),
                    process_id: crate::ids::ProcessId::generate(),
                    exit_code: 0,
                    stdout_artifact_id: Some(ArtifactId::generate()),
                    stderr_artifact_id: None,
                }],
            }),
            DomainEvent::AgentMessageSent(AgentMessageSent {
                message_id: crate::ids::AgentMessageId::generate(),
                from_agent_id: AgentId::generate(),
                to_agent_id: AgentId::generate(),
                task_id: crate::ids::TaskId::generate(),
                r#type: crate::agent::MessageType::Answer,
                body: "the fixture is tests/parse.rs".into(),
                references: vec![crate::agent::MessageReference::Artifact(
                    ArtifactId::generate(),
                )],
                in_reply_to: Some(crate::ids::AgentMessageId::generate()),
                priority: crate::agent::MessagePriority::High,
            }),
            DomainEvent::AgentMessageRead(AgentMessageRead {
                message_id: crate::ids::AgentMessageId::generate(),
            }),
            DomainEvent::ExtensionInstalled(ExtensionInstalled {
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                source: crate::extension::ExtensionSource::User,
                cause: InstallCause::Discovered,
            }),
            DomainEvent::ExtensionEnabled(ExtensionEnabled {
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                enabled_by: crate::principal::LOCAL_USER,
                reach: None,
            }),
            DomainEvent::EditorServerForgotten(EditorServerForgotten {
                folder: "/home/me/project".into(),
                name: "issues".into(),
                forgotten_by: PrincipalId::generate(),
            }),
            DomainEvent::ExtensionDisabled(ExtensionDisabled {
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                cause: DisableCause::DigestChanged,
                disabled_by: None,
            }),
            DomainEvent::ExtensionPluginStarted(ExtensionPluginStarted {
                instance_id: crate::ids::PluginInstanceId::generate(),
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
            }),
            DomainEvent::ExtensionPluginHealthChanged(ExtensionPluginHealthChanged {
                instance_id: crate::ids::PluginInstanceId::generate(),
                status: crate::plugin::PluginInstanceStatus::Running,
                interfaces: vec![crate::plugin::AgreedInterface {
                    interface: crate::plugin::PluginInterface::TelemetryExporter,
                    version: 1,
                }],
                reason: "it agreed its interfaces".into(),
            }),
            DomainEvent::ExtensionPluginStopped(ExtensionPluginStopped {
                instance_id: crate::ids::PluginInstanceId::generate(),
                reason: "a person disabled it".into(),
            }),
            DomainEvent::SkillActivated(SkillActivated {
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                agent_id: AgentId::generate(),
                task_id: crate::ids::TaskId::generate(),
            }),
            DomainEvent::SkillReferenceLoaded(SkillReferenceLoaded {
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                agent_id: AgentId::generate(),
                task_id: crate::ids::TaskId::generate(),
                path: "references/checklist.md".into(),
            }),
            DomainEvent::IntegrationCatalogUpdated(IntegrationCatalogUpdated {
                prompts: 2,
                resources: 5,
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                catalog_version: 2,
                listed: 100,
                added: 3,
                removed: 1,
                changed: vec!["create_issue".into()],
                changed_unnamed: 3,
            }),
            DomainEvent::IntegrationCardRecorded(IntegrationCardRecorded {
                extension_id: crate::ids::ExtensionId::generate(),
                identity: identity(),
                card: crate::remote_agent::RemoteAgentCard {
                    artifact_id: ArtifactId::generate(),
                    digest: identity().digest,
                    name: "Reviewer".into(),
                    version: "2.1".into(),
                    description: "Reviews a change".into(),
                    endpoint: "https://agent.example/a2a".into(),
                    tenant: None,
                    protocol_version: "1.0".into(),
                    streaming: true,
                    fetched_at: Timestamp::from_unix_nanos(0).expect("in range"),
                },
                card_version: 1,
            }),
            DomainEvent::RemoteTaskCreated(RemoteTaskCreated {
                remote_task: crate::remote_agent::RemoteTask {
                    id: crate::ids::RemoteTaskId::generate(),
                    integration_id: crate::ids::ExtensionId::generate(),
                    task_id: crate::ids::TaskId::generate(),
                    operation_id: crate::ids::OperationId::generate(),
                    requested_by_agent_id: AgentId::generate(),
                    session_id: crate::ids::SessionId::generate(),
                    remote_id: None,
                    context_id: None,
                    state: None,
                    ending: None,
                    created_at: Timestamp::from_unix_nanos(0).expect("in range"),
                    updated_at: Timestamp::from_unix_nanos(0).expect("in range"),
                    ended_at: None,
                },
            }),
            DomainEvent::RemoteTaskUpdated(RemoteTaskUpdated {
                remote_task_id: crate::ids::RemoteTaskId::generate(),
                state: crate::remote_agent::RemoteTaskState::Working,
                remote_id: Some("task-1".into()),
                context_id: Some("context-1".into()),
            }),
            DomainEvent::RemoteTaskEnded(RemoteTaskEnded {
                remote_task_id: crate::ids::RemoteTaskId::generate(),
                ending: crate::remote_agent::RemoteTaskEnding::Finished,
                state: Some(crate::remote_agent::RemoteTaskState::Completed),
                artifacts: vec![ArtifactId::generate()],
                remote_id: None,
                context_id: None,
            }),
            DomainEvent::RemoteTaskMessageReceived(RemoteTaskMessageReceived {
                message_id: crate::ids::AgentMessageId::generate(),
                remote_task_id: crate::ids::RemoteTaskId::generate(),
                to_agent_id: AgentId::generate(),
                task_id: crate::ids::TaskId::generate(),
                r#type: crate::agent::MessageType::Question,
                body: "which branch?".into(),
            }),
            DomainEvent::RemoteTaskMessageSent(RemoteTaskMessageSent {
                message_id: crate::ids::AgentMessageId::generate(),
                from_agent_id: AgentId::generate(),
                remote_task_id: crate::ids::RemoteTaskId::generate(),
                task_id: crate::ids::TaskId::generate(),
                r#type: crate::agent::MessageType::Answer,
                body: "main".into(),
                in_reply_to: Some(crate::ids::AgentMessageId::generate()),
            }),
            DomainEvent::ProgramTaskCreated(ProgramTaskCreated {
                program_task: crate::program_agent::ProgramTask {
                    id: crate::ids::ProgramTaskId::generate(),
                    integration_id: crate::ids::ExtensionId::generate(),
                    task_id: crate::ids::TaskId::generate(),
                    operation_id: crate::ids::OperationId::generate(),
                    requested_by_agent_id: AgentId::generate(),
                    session_id: crate::ids::SessionId::generate(),
                    role: crate::agent::EpistemicRole::Implementer,
                    continues: None,
                    model: Some("gemini-4-neon".into()),
                    effort: Some("high".into()),
                    workspace_id: None,
                    process_id: None,
                    runs: 0,
                    worked_ms: 0,
                    limits: crate::program_agent::ProgramLimits {
                        wall_time_ms: 1_800_000,
                        tokens: Some(500_000),
                        plan_percent: Some(20),
                        past_plan_tokens: None,
                        cost: None,
                    },
                    program_version: None,
                    conversation_id: None,
                    pause: None,
                    report: None,
                    ending: None,
                    created_at: Timestamp::from_unix_nanos(0).expect("in range"),
                    started_at: None,
                    ended_at: None,
                },
                not_run: Vec::new(),
            }),
            DomainEvent::ProgramTaskStarted(ProgramTaskStarted {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                workspace_id: WorkspaceId::generate(),
                process_id: ProcessId::generate(),
                run: 1,
                worked_ms: 0,
            }),
            DomainEvent::ProgramTaskEnded(ProgramTaskEnded {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                ending: crate::program_agent::ProgramTaskEnding::Finished,
                worked_ms: 61_000,
                report: Some(crate::program_agent::ProgramReport {
                    input_tokens: Some(11_354),
                    cached_tokens: Some(4_096),
                    output_tokens: Some(51),
                    plan_permille: Some(4),
                    past_plan_tokens: Some(2),
                    cost: None,
                    refused_actions: 1,
                }),
            }),
            DomainEvent::ProgramConversationOpened(ProgramConversationOpened {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                conversation_id: "conversation-1".into(),
                model: Some("gemini-4-neon".into()),
                effort: Some("high".into()),
                program_version: Some("1.6.4".into()),
            }),
            DomainEvent::ProgramTaskPaused(ProgramTaskPaused {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                pause: crate::program_agent::ProgramPause {
                    reason: crate::program_agent::ProgramPauseReason::PlanSpent,
                    at: Timestamp::from_unix_nanos(0).expect("in range"),
                    until: Some(Timestamp::from_unix_nanos(1_000).expect("in range")),
                    goes_on: None,
                },
                worked_ms: 61_000,
                report: None,
            }),
            DomainEvent::ProgramSaid(ProgramSaid {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                content: ContentRef::inline("I will read the tests first.").unwrap(),
                so_far: None,
            }),
            DomainEvent::ProgramPlanned(ProgramPlanned {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                entries: vec![ProgramPlanEntry {
                    title: "Read the tests".into(),
                    status: ProgramPlanStatus::InProgress,
                }],
            }),
            DomainEvent::ProgramTaskExtended(ProgramTaskExtended {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                limits: crate::program_agent::ProgramLimits::default(),
                model: Some("gemini-3-pro".into()),
                effort: None,
                goes_on: Some(crate::program_agent::ProgramGoesOn::WhenItReturns),
            }),
            DomainEvent::ProgramPersonMessageRead(ProgramPersonMessageRead {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                sent: EventId::generate(),
            }),
            DomainEvent::ProgramReported(ProgramReported {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                artifact_id: ArtifactId::generate(),
            }),
            DomainEvent::ProgramStepBegan(ProgramStepBegan {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                kind: crate::program_agent::ProgramStepKind::Edit,
                title: "File calc.py".into(),
            }),
            DomainEvent::ProgramQuestionSettled(ProgramQuestionSettled {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                message_id: crate::ids::AgentMessageId::generate(),
                answered: true,
            }),
            DomainEvent::ProgramStepEnded(ProgramStepEnded {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                step: crate::program_agent::ProgramStep {
                    kind: crate::program_agent::ProgramStepKind::Edit,
                    title: "File calc.py".into(),
                    failed: false,
                },
                began: true,
                so_far: Some(ProgramSoFar {
                    worked_ms: 5_000,
                    used: crate::program_agent::ProgramReport::default(),
                }),
            }),
            DomainEvent::ProgramMessageReceived(ProgramMessageReceived {
                message_id: crate::ids::AgentMessageId::generate(),
                program_task_id: crate::ids::ProgramTaskId::generate(),
                to_agent_id: AgentId::generate(),
                task_id: crate::ids::TaskId::generate(),
                r#type: crate::agent::MessageType::Question,
                body: "Which colour? red, green or blue".into(),
                in_reply_to: None,
                from_host: false,
            }),
            DomainEvent::ProgramMessageSent(ProgramMessageSent {
                message_id: crate::ids::AgentMessageId::generate(),
                from_agent_id: AgentId::generate(),
                program_task_id: crate::ids::ProgramTaskId::generate(),
                task_id: crate::ids::TaskId::generate(),
                r#type: crate::agent::MessageType::Answer,
                body: "green".into(),
                in_reply_to: Some(crate::ids::AgentMessageId::generate()),
            }),
            DomainEvent::ProgramPersonMessageSent(ProgramPersonMessageSent {
                program_task_id: crate::ids::ProgramTaskId::generate(),
                principal_id: crate::principal::LOCAL_USER,
                content: ContentRef::inline("leave the tests alone").unwrap(),
            }),
            DomainEvent::CredentialBindingRecorded(CredentialBindingRecorded {
                binding: crate::inference::CredentialBinding {
                    destinations: Vec::new(),
                    reveal: false,
                    injection: None,
                    id: crate::ids::CredentialBindingId::generate(),
                    name: "github".into(),
                    credential_type: crate::inference::CredentialType::ApiKey,
                    provider_or_integration: "github".into(),
                    principal_id: crate::principal::LOCAL_USER,
                    storage_ref: vec![crate::inference::CredentialSource::Environment {
                        variable: "GITHUB_TOKEN".into(),
                    }],
                    policy_tags: Vec::new(),
                    status: crate::inference::CredentialStatus::Active,
                },
            }),
            DomainEvent::CredentialBindingRevoked(CredentialBindingRevoked {
                binding_id: crate::ids::CredentialBindingId::generate(),
                name: "github".into(),
            }),
            DomainEvent::InferenceModelRecorded(InferenceModelRecorded { model: model() }),
            DomainEvent::InferenceDeploymentRecorded(InferenceDeploymentRecorded {
                deployment: deployment(),
                declared_claims: Vec::new(),
            }),
            DomainEvent::InferenceDeploymentUnavailable(InferenceDeploymentUnavailable {
                deployment_id: crate::ids::DeploymentId::generate(),
                name: "primary".into(),
            }),
            DomainEvent::InferenceCapabilityRecorded(InferenceCapabilityRecorded {
                claim: crate::inference::CapabilityClaim {
                    subject: crate::inference::ClaimSubject::Deployment {
                        deployment_id: crate::ids::DeploymentId::generate(),
                    },
                    capability: "tools".into(),
                    value: serde_json::Value::Bool(true),
                    source: crate::inference::CapabilityClaimSource::Discovered,
                    observed_at: Timestamp::UNIX_EPOCH,
                    test_version: None,
                },
            }),
            DomainEvent::InferenceCapabilityWithdrawn(InferenceCapabilityWithdrawn {
                subject: crate::inference::ClaimSubject::Deployment {
                    deployment_id: crate::ids::DeploymentId::generate(),
                },
                capability: "tools".into(),
                test_version: "oath-contract-1".into(),
            }),
            DomainEvent::OperationDispatched(OperationDispatched {
                operation_id: OperationId::generate(),
                files: vec![DispatchedFile {
                    path: "src/lib.rs".into(),
                    before: Some("blake3:aa".into()),
                    after: Some("blake3:bb".into()),
                    target: Some("src/lib.rs".into()),
                }],
            }),
            DomainEvent::OperationCancelled(OperationCancelled {
                operation_id: OperationId::generate(),
                reason: "its host stopped before it was dispatched".into(),
            }),
            DomainEvent::OperationUnknown(OperationUnknown {
                operation_id: OperationId::generate(),
                reason: "its host stopped after it was dispatched".into(),
            }),
            DomainEvent::OperationResolved(OperationResolved {
                operation_id: OperationId::generate(),
                resolution: OperationResolution::Happened,
            }),
            DomainEvent::CapabilityGrantExpired(CapabilityGrantExpired {
                grant_id: GrantId::generate(),
            }),
            DomainEvent::CapabilityGrantInvalidated(CapabilityGrantInvalidated {
                grant_id: GrantId::generate(),
                reason: "its task has ended".into(),
            }),
            DomainEvent::CapabilityGrantHeld(CapabilityGrantHeld {
                grant_id: GrantId::generate(),
                operation_id: OperationId::generate(),
            }),
            DomainEvent::CapabilityGrantReleased(CapabilityGrantReleased {
                grant_id: GrantId::generate(),
                operation_id: OperationId::generate(),
            }),
            DomainEvent::RecoveryStarted(RecoveryStarted {
                previous_host_last_alive_at: Some(Timestamp::UNIX_EPOCH),
            }),
            DomainEvent::RecoveryCompleted(RecoveryCompleted {
                counts: RecoveryCounts {
                    turns_interrupted: 1,
                    operations_unknown: 1,
                    ..RecoveryCounts::default()
                },
            }),
            DomainEvent::DeploymentHealthChanged(DeploymentHealthChanged {
                deployment_id: crate::ids::DeploymentId::generate(),
                from: crate::inference::HealthState::Healthy,
                to: crate::inference::HealthState::Cooldown,
                error_class: Some(crate::inference::RetryReason::RateLimit),
            }),
            DomainEvent::InferenceWaiting(InferenceWaiting {
                deployment_id: crate::ids::DeploymentId::generate(),
                deployment: "opus".into(),
                error_class: crate::inference::RetryReason::RateLimit,
                until: Timestamp::UNIX_EPOCH,
            }),
            DomainEvent::InferenceRefused(InferenceRefused {
                invocation_id: InvocationId::generate(),
                model: "opus".into(),
                blocked: false,
                category: Some("cyber".into()),
                message: "it may help an attack".into(),
                answered_by: Some("sonnet".into()),
            }),
            DomainEvent::AssistantProgressRecorded(AssistantProgressRecorded {
                invocation_id: InvocationId::generate(),
                content: ContentRef::inline("looking in the parser first").unwrap(),
            }),
            DomainEvent::InferenceNoted(InferenceNoted {
                deployment: "opus".into(),
                note: crate::inference::ServingNote::LongPrompt {
                    over_input_tokens: 272_000,
                },
            }),
            DomainEvent::RouteLeaseStarted(RouteLeaseStarted {
                lease: crate::inference::RouteLease {
                    id: crate::ids::RouteLeaseId::generate(),
                    session_id: SessionId::generate(),
                    agent_id: Some(AgentId::generate()),
                    task_id: Some(crate::ids::TaskId::generate()),
                    workload_class: crate::inference::WorkloadClass::AgentForeground,
                    model_id: crate::ids::ModelId::generate(),
                    deployment_id: crate::ids::DeploymentId::generate(),
                    started_at: Timestamp::UNIX_EPOCH,
                    ended_at: None,
                    end_reason: None,
                },
            }),
            DomainEvent::RouteLeaseEnded(RouteLeaseEnded {
                lease_id: crate::ids::RouteLeaseId::generate(),
                reason: crate::inference::LeaseEndReason::TaskEnded,
            }),
            DomainEvent::SessionRoutePinned(SessionRoutePinned {
                session_id: SessionId::generate(),
                pin: crate::session::RoutePin {
                    kind: crate::session::RoutePinKind::Provider,
                    target: "openai".into(),
                    principal_id: crate::principal::LOCAL_USER,
                    set_at: Timestamp::UNIX_EPOCH,
                },
            }),
            DomainEvent::SessionRouteUnpinned(SessionRouteUnpinned {
                session_id: SessionId::generate(),
                unpinned_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::SessionReasoningSet(SessionReasoningSet {
                session_id: SessionId::generate(),
                level: Some(crate::inference::ReasoningIntensity::High),
                set_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::TurnMessageReceived(TurnMessageReceived {
                turn_id: TurnId::generate(),
                message: UserMessageReceived {
                    content: ContentRef::inline("the other file, please").unwrap(),
                    attachments: Vec::new(),
                    files: Vec::new(),
                    integration_prompt: None,
                    integration_prompt_answer: None,
                },
                now: false,
            }),
            DomainEvent::TurnMessageHeard(TurnMessageHeard {
                turn_id: TurnId::generate(),
                messages: vec![EventId::generate()],
                after: Some(3),
            }),
            DomainEvent::TurnMessageWithdrawn(TurnMessageWithdrawn {
                turn_id: TurnId::generate(),
                message: EventId::generate(),
            }),
            DomainEvent::BrowserStarted(BrowserStarted {
                run: crate::browser::BrowserRun {
                    id: crate::ids::BrowserId::generate(),
                    session_id: SessionId::generate(),
                    agent_id: AgentId::generate(),
                    task_id: TaskId::generate(),
                    pages: crate::sandbox::BrowserPages::Own,
                    site: None,
                    process_id: ProcessId::generate(),
                    started_at: Timestamp::UNIX_EPOCH,
                    ended_at: None,
                    end_reason: None,
                },
            }),
            DomainEvent::BrowserNavigated(BrowserNavigated {
                browser_id: crate::ids::BrowserId::generate(),
                tab: "tab-1".into(),
                address: "http://localhost:3000/".into(),
            }),
            DomainEvent::BrowserLoaded(BrowserLoaded {
                browser_id: crate::ids::BrowserId::generate(),
                hosts: vec!["cdn.example.com".into()],
                more: 0,
            }),
            DomainEvent::BrowserTakenOver(BrowserTakenOver {
                browser_id: crate::ids::BrowserId::generate(),
                by: crate::principal::LOCAL_USER,
                taken: true,
                typed: false,
            }),
            DomainEvent::BrowserEnded(BrowserEnded {
                browser_id: crate::ids::BrowserId::generate(),
                reason: crate::browser::BrowserEndReason::Idle,
            }),
            DomainEvent::SessionSpeedSet(SessionSpeedSet {
                session_id: SessionId::generate(),
                speed: Some(crate::inference::Speed::Fast),
                set_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::SessionTitleSet(SessionTitleSet {
                session_id: SessionId::generate(),
                given_by: crate::session::TitleGiver::Agent,
                title: Some("Wait longer at sign-in".into()),
                called: Some("Sign-in".into()),
            }),
            DomainEvent::SessionPaused(SessionPaused {
                session_id: SessionId::generate(),
                paused_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::SessionResumed(SessionResumed {
                session_id: SessionId::generate(),
                resumed_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::SessionArchived(SessionArchived {
                session_id: SessionId::generate(),
                archived_from: crate::session::SessionStatus::Completed,
                archived_by: crate::principal::LOCAL_USER,
                restore_id: None,
            }),
            DomainEvent::SessionUnarchived(SessionUnarchived {
                session_id: SessionId::generate(),
                restored: crate::session::SessionStatus::Completed,
                unarchived_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::SessionDeleted(SessionDeleted::new(
                SessionId::generate(),
                crate::principal::LOCAL_USER,
                &crate::checkpoint::GlobalSeqRange::covering([
                    crate::event::GlobalSeq::new(3),
                    crate::event::GlobalSeq::new(4),
                    crate::event::GlobalSeq::new(9),
                ]),
            )),
            DomainEvent::RuntimeCheckpointCreated(RuntimeCheckpointCreated {
                checkpoint_id: crate::ids::CheckpointId::generate(),
                session_id: SessionId::generate(),
                at_event_id: EventId::generate(),
                task_state_artifact: Some(ArtifactId::generate()),
            }),
            DomainEvent::PersonQuestionAsked(PersonQuestionAsked {
                question_id: crate::ids::PersonQuestionId::generate(),
                task_id: TaskId::generate(),
                agent_id: AgentId::generate(),
                question: "Which branch should I base this on?".into(),
                choices: vec!["main".into(), "release".into()],
                place: None,
            }),
            DomainEvent::PersonQuestionAnswered(PersonQuestionAnswered {
                question_id: crate::ids::PersonQuestionId::generate(),
                answer: "main".into(),
                answered_by: crate::principal::LOCAL_USER,
                files: Vec::new(),
                declined: false,
            }),
            DomainEvent::PersonQuestionWithdrawn(PersonQuestionWithdrawn {
                question_id: crate::ids::PersonQuestionId::generate(),
            }),
            DomainEvent::KernelNamespaceDiscarded(KernelNamespaceDiscarded {
                session_id: SessionId::generate(),
                snapshot_id: KernelSnapshotId::generate(),
                discarded_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::KernelDisplayProduced(KernelDisplayProduced::new(
                KernelId::generate(),
                OperationId::generate(),
                0,
                vec![crate::kernel::DisplayRepresentation {
                    media_type: crate::kernel::DisplayMediaType::ImagePng,
                    size: 2_048,
                    artifact_id: ArtifactId::generate(),
                }],
                Some("<Figure size 640x480 with 1 Axes>"),
            )),
            DomainEvent::KernelEnvironmentRecorded(KernelEnvironmentRecorded {
                environment_id: crate::ids::KernelEnvironmentId::generate(),
                workspace_id: WorkspaceId::generate(),
                requirements: vec!["numpy==2.1.3".into(), "pandas[excel]".into()],
                lock_artifact_id: Some(ArtifactId::generate()),
                digest: Some(digest()),
                runtime_version: "3.13.15".into(),
                replaces: Some(crate::ids::KernelEnvironmentId::generate()),
                recorded_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::IntegrationSignedIn(IntegrationSignedIn {
                extension_id: crate::ids::ExtensionId::generate(),
                issuer: "https://auth.example.com".into(),
                scopes: vec!["repo".into()],
                expires_at: Some(Timestamp::UNIX_EPOCH),
                signed_in_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::IntegrationSignedOut(IntegrationSignedOut {
                extension_id: crate::ids::ExtensionId::generate(),
                revoked: true,
                signed_out_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::TaskTainted(TaskTainted {
                task_id: crate::ids::TaskId::generate(),
                kind: crate::task::TaintKind::PrivateData,
                source: crate::task::TaintSource::Integration(crate::ids::ExtensionId::generate()),
                operation_id: Some(OperationId::generate()),
                from_task_id: Some(crate::ids::TaskId::generate()),
            }),
            DomainEvent::TaskContinuationHeld(TaskContinuationHeld {
                task_id: crate::ids::TaskId::generate(),
                turn_id: TurnId::generate(),
                reason: crate::session::ContinuationHeldReason::DownTooLong,
                down_seconds: Some(11_520),
                in_a_row: 1,
                backup_taken_at: None,
            }),
            DomainEvent::StoreRestored(StoreRestored::new(
                Timestamp::UNIX_EPOCH,
                "0.4.11",
                46,
                false,
            )),
            DomainEvent::WorkspaceInstructionAccepted(WorkspaceInstructionAccepted {
                workspace_id: WorkspaceId::generate(),
                path: "docs/AGENTS.md".into(),
                digest: digest(),
                accepted_by: Some(crate::principal::LOCAL_USER),
            }),
            DomainEvent::WorkspaceInstructionChanged(WorkspaceInstructionChanged {
                workspace_id: WorkspaceId::generate(),
                path: "AGENTS.md".into(),
                digest: digest(),
                could_have_written: Some(crate::workspace::InstructionWriter::Process),
            }),
            DomainEvent::IntegrationSignInRequested(IntegrationSignInRequested {
                integration_id: crate::ids::ExtensionId::generate(),
                operation_id: OperationId::generate(),
                turn_id: TurnId::generate(),
                agent_id: AgentId::generate(),
                tool: "mcp.github.create_issue".into(),
                from_code: true,
            }),
            DomainEvent::IntegrationSignInDeclined(IntegrationSignInDeclined {
                integration_id: crate::ids::ExtensionId::generate(),
                operation_ids: vec![OperationId::generate()],
                declined_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::ArtifactCollected(ArtifactCollected {
                count: 3,
                bytes: 4_096,
                cutoff: Timestamp::UNIX_EPOCH,
            }),
            DomainEvent::IntegrationToolsAccepted(IntegrationToolsAccepted {
                extension_id: crate::ids::ExtensionId::generate(),
                tools: vec![AcceptedTool {
                    tool: "create_issue".into(),
                    digest: digest(),
                }],
                accepted_by: crate::principal::LOCAL_USER,
            }),
            DomainEvent::IntegrationAccountChanged(IntegrationAccountChanged {
                extension_id: crate::ids::ExtensionId::generate(),
                rules_revoked: 2,
                grants_revoked: 1,
            }),
            DomainEvent::RestorePointTaken(restore_point_taken()),
            DomainEvent::RestorePointClosed(RestorePointClosed {
                restore_point_id: crate::ids::RestorePointId::generate(),
                scan_id: crate::ids::WorkspaceScanId::generate(),
                closed_by: crate::restore::RestorePointClosedBy::Waited,
                changes: crate::restore::ChangeCounts {
                    by_kind: [(crate::restore::EntryKind::File, 3)].into(),
                    by_writer: [(crate::restore::ChangeWriter::FileTool, 3)].into(),
                },
            }),
            DomainEvent::RestoreStarted(restore_started()),
            DomainEvent::WorkspaceRestored(WorkspaceRestored::new(
                crate::ids::RestoreId::generate(),
                [(crate::restore::RestoreDisposition::Restore, 4)].into(),
                &["AGENTS.md".to_owned()],
                Some(ArtifactId::generate()),
                SessionId::generate(),
                crate::principal::LOCAL_USER,
            )),
            DomainEvent::RestoreRolledBack(RestoreRolledBack::new(
                crate::ids::RestoreId::generate(),
                Some("src/lib.rs"),
                "src/lib.rs changed since the plan",
                crate::principal::LOCAL_USER,
            )),
            DomainEvent::RestorePointsExpired(RestorePointsExpired {
                restore_points: 2,
                scans: 3,
                blobs: 4,
                bytes: 5,
            }),
            DomainEvent::ProtectedPathAttempt(
                ProtectedPathAttempt::new(
                    ProcessId::generate(),
                    WorkspaceId::generate(),
                    Some(OperationId::generate()),
                    &[ProtectedPathFound {
                        path: "vendor/lib/.git".into(),
                        kind: ProtectedPathKind::Git,
                        outcome: QuarantineOutcome::Moved,
                    }],
                )
                .with_modes_restored(&["vendor".to_owned()]),
            ),
            DomainEvent::EgressDenied(EgressDenied {
                process_id: ProcessId::generate(),
                operation_id: Some(OperationId::generate()),
                host: "metadata.example.internal".into(),
                port: 80,
                address: Some("169.254.169.254".parse().unwrap()),
                reason: crate::egress::EgressDenialReason::AddressRefused,
                refusals: 1,
            }),
            DomainEvent::EgressUsed(EgressUsed {
                process_id: ProcessId::generate(),
                operation_id: Some(OperationId::generate()),
                host: "crates.io".into(),
                port: 443,
                connections: 3,
                bytes_sent: 2_048,
                bytes_received: 1 << 20,
                first_at: Timestamp::UNIX_EPOCH,
                last_at: Timestamp::UNIX_EPOCH,
                binding_id: None,
            }),
            DomainEvent::SecretRevealRequested(SecretRevealRequested {
                operation_id: OperationId::generate(),
                binding_id: crate::ids::CredentialBindingId::generate(),
                variable: "SIGNING_KEY".into(),
            }),
        ]
    }

    fn restore_point_taken() -> RestorePointTaken {
        RestorePointTaken {
            restore_point_id: crate::ids::RestorePointId::generate(),
            workspace_id: WorkspaceId::generate(),
            turn_id: Some(TurnId::generate()),
            restore_id: None,
            reason: crate::restore::RestorePointReason::TurnStarted,
            scan_id: crate::ids::WorkspaceScanId::generate(),
            coverage: crate::restore::RestoreCoverage::Partial,
            kept: 768,
            not_kept: [(crate::restore::NotKept::Ignored, 1)].into(),
            left_out: 1,
        }
    }

    fn restore_started() -> RestoreStarted {
        RestoreStarted::new(
            crate::ids::RestoreId::generate(),
            crate::restore::RestoreTarget::Turn {
                turn_id: TurnId::generate(),
            },
            digest(),
            ArtifactId::generate(),
            &[crate::ids::RestorePointId::generate()],
            Some(crate::ids::CheckpointId::generate()),
            Some(SessionId::generate()),
            (3, 1),
            crate::principal::LOCAL_USER,
        )
    }

    // An archive recorded before archives named their restore reads back with
    // its own bytes; one a restore made names it; no schema version moves.
    #[test]
    fn an_archive_recorded_before_reads_back_byte_for_byte_and_a_restores_names_it() {
        let session = SessionId::generate();
        let before = format!(
            r#"{{"type":"session.archived","data":{{"session_id":"{session}","archived_from":"ACTIVE","archived_by":"{}"}}}}"#,
            crate::principal::LOCAL_USER
        );
        let read: DomainEvent = serde_json::from_str(&before).unwrap();
        let DomainEvent::SessionArchived(archived) = &read else {
            panic!("an archive");
        };
        assert_eq!(archived.restore_id, None);
        assert_eq!(serde_json::to_string(&read).unwrap(), before);
        assert_eq!(read.schema_version(), SchemaVersion::V1);
        let restore = crate::ids::RestoreId::generate();
        let by_restore = DomainEvent::SessionArchived(SessionArchived {
            restore_id: Some(restore),
            ..archived.clone()
        });
        let value = serde_json::to_value(&by_restore).unwrap();
        assert_eq!(value["data"]["restore_id"], restore.to_string());
        assert_eq!(
            serde_json::from_value::<DomainEvent>(value).unwrap(),
            by_restore
        );
    }

    // `workspace.instruction.changed`'s writer read from a ledger written
    // before `RESTORE` joined the list reads back byte for byte, each of the
    // four; `RESTORE` reads too; and a writer the list does not close is never
    // read.
    #[test]
    fn an_instruction_writer_recorded_before_reads_back_and_restore_joins_the_closed_list() {
        let folder = WorkspaceId::generate();
        let digest = digest();
        for writer in [
            "CHANGE_SET",
            "PROCESS",
            "FILE_TOOL",
            "DELETED_SESSION",
            "RESTORE",
        ] {
            let recorded = format!(
                r#"{{"type":"workspace.instruction.changed","data":{{"workspace_id":"{folder}","path":"AGENTS.md","digest":"{digest}","could_have_written":"{writer}"}}}}"#
            );
            let read: DomainEvent = serde_json::from_str(&recorded).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), recorded, "{writer}");
        }
        assert_eq!(
            serde_json::to_value(crate::workspace::InstructionWriter::Restore).unwrap(),
            "RESTORE"
        );
        let unknown = format!(
            r#"{{"type":"workspace.instruction.changed","data":{{"workspace_id":"{folder}","path":"AGENTS.md","digest":"{digest}","could_have_written":"UNDO"}}}}"#
        );
        assert!(serde_json::from_str::<DomainEvent>(&unknown).is_err());
    }

    // Each restore event's additive fields are absent when they have nothing to
    // say, so a payload with none of them keeps its bytes.
    #[test]
    fn a_restore_events_absent_fields_are_left_out_of_its_bytes() {
        let point = crate::ids::RestorePointId::generate();
        let workspace = WorkspaceId::generate();
        let restore = crate::ids::RestoreId::generate();
        let scan = crate::ids::WorkspaceScanId::generate();
        let taken = format!(
            r#"{{"type":"workspace.restore_point.taken","data":{{"restore_point_id":"{point}","workspace_id":"{workspace}","restore_id":"{restore}","reason":"RESTORE","scan_id":"{scan}","coverage":"WHOLE","kept":3,"left_out":0}}}}"#
        );
        let read: DomainEvent = serde_json::from_str(&taken).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), taken);
        let person = crate::principal::LOCAL_USER;
        let session = SessionId::generate();
        let restored = format!(
            r#"{{"type":"workspace.restored","data":{{"restore_id":"{restore}","dispositions":{{"RESTORE":2}},"continued_in":"{session}","requested_by":"{person}"}}}}"#
        );
        let read: DomainEvent = serde_json::from_str(&restored).unwrap();
        let DomainEvent::WorkspaceRestored(event) = &read else {
            panic!("a completion");
        };
        assert!(event.instruction_files.is_empty() && event.diff_artifact_id.is_none());
        assert_eq!(event.instruction_files_written, 0);
        assert_eq!(serde_json::to_string(&read).unwrap(), restored);
        let rolled = format!(
            r#"{{"type":"workspace.restore.rolled_back","data":{{"restore_id":"{restore}","reason":"the disk is full","requested_by":"{person}"}}}}"#
        );
        let read: DomainEvent = serde_json::from_str(&rolled).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), rolled);
        let journal = crate::ids::RestoreId::generate();
        let redo = format!(
            r#"{{"type":"workspace.restore.started","data":{{"restore_id":"{restore}","target":{{"kind":"RESTORE","restore_id":"{journal}"}},"plan_digest":"{}","plan_artifact_id":"artifact_01920000-0000-7000-8000-000000000001","point_ids":["{point}"],"points":1,"restores":1,"leaves":0,"requested_by":"{person}"}}}}"#,
            digest()
        );
        let read: DomainEvent = serde_json::from_str(&redo).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), redo);
    }

    // What a restore's events list is bounded whatever the restore, and what
    // they count is counted whole.
    #[test]
    fn a_restores_events_name_within_their_bound_and_count_everything() {
        let points: Vec<crate::ids::RestorePointId> = (0..RestoreStarted::POINTS_NAMED + 7)
            .map(|_| crate::ids::RestorePointId::generate())
            .collect();
        let started = RestoreStarted::new(
            crate::ids::RestoreId::generate(),
            crate::restore::RestoreTarget::Before {
                turn_id: TurnId::generate(),
            },
            digest(),
            ArtifactId::generate(),
            &points,
            Some(crate::ids::CheckpointId::generate()),
            Some(SessionId::generate()),
            (1, 2),
            crate::principal::LOCAL_USER,
        );
        assert_eq!(started.point_ids.len(), RestoreStarted::POINTS_NAMED);
        assert_eq!(
            started.point_ids[..],
            points[..RestoreStarted::POINTS_NAMED]
        );
        assert_eq!(started.points as usize, points.len());

        let files: Vec<String> = (0..200)
            .map(|i| format!("{}{i}/AGENTS.md", "deep/".repeat(400)))
            .collect();
        let restored = WorkspaceRestored::new(
            crate::ids::RestoreId::generate(),
            std::collections::BTreeMap::new(),
            &files,
            None,
            SessionId::generate(),
            crate::principal::LOCAL_USER,
        );
        assert!(restored.instruction_files.len() <= WorkspaceRestored::INSTRUCTION_FILES_NAMED);
        assert!(!restored.instruction_files.is_empty());
        assert!(
            restored
                .instruction_files
                .iter()
                .all(
                    |path| path.chars().count() <= ProtectedPathAttempt::PATH_CHARS
                        && path.ends_with("/AGENTS.md")
                )
        );
        assert_eq!(restored.instruction_files_written, 200);
        assert!(serde_json::to_vec(&restored).unwrap().len() < 32 * 1024);

        let rolled = RestoreRolledBack::new(
            crate::ids::RestoreId::generate(),
            Some(&"a/".repeat(3000)),
            &"x".repeat(5_000),
            crate::principal::LOCAL_USER,
        );
        assert_eq!(
            rolled.reason.chars().count(),
            RestoreRolledBack::REASON_CHARS
        );
        assert!(rolled.path.as_ref().unwrap().chars().count() <= ProtectedPathAttempt::PATH_CHARS);
        assert!(serde_json::to_vec(&rolled).unwrap().len() < 8 * 1024);
    }

    fn model() -> crate::inference::ModelDescriptor {
        crate::inference::ModelDescriptor {
            id: crate::ids::ModelId::generate(),
            name: "frontier".into(),
            family: "claude".into(),
            version: "1".into(),
            provider_agnostic_name: None,
            modalities: vec![crate::inference::Modality::Text],
            context_limit: 200_000,
            output_limit: 8_192,
            capability_claims: Vec::new(),
            benchmark_scores: Vec::new(),
            lifecycle_status: crate::inference::ModelLifecycle::Active,
            config_digest: None,
        }
    }

    fn deployment() -> crate::inference::DeploymentDescriptor {
        crate::inference::DeploymentDescriptor {
            id: crate::ids::DeploymentId::generate(),
            name: "primary".into(),
            model_id: crate::ids::ModelId::generate(),
            provider: crate::inference::ProviderKind::Anthropic,
            provider_model: "m".into(),
            endpoint: "https://api.example".into(),
            region: None,
            credential_binding_id: None,
            credential_pool_id: None,
            service_tier: None,
            context_override: None,
            slots: None,
            local_network: false,
            pricing: None,
            policy_tags: vec![crate::inference::PolicyTag::Cloud],
            workloads: Vec::new(),
            status: crate::inference::DeploymentStatus::Available,
            config_digest: None,
        }
    }

    fn identity() -> crate::extension::ExtensionIdentity {
        crate::extension::ExtensionIdentity {
            class: crate::extension::ExtensionClass::ExternalIntegration,
            publisher: "user".into(),
            name: "github".into(),
            version: "0.0.0".into(),
            digest: digest(),
        }
    }

    #[test]
    fn a_conflict_names_a_bounded_number_of_paths_and_counts_them_all() {
        // A change set can conflict on more paths than an event may be large,
        // so the event names some and counts all.
        let paths: Vec<String> = (0..1000).map(|i| format!("f{i}")).collect();
        let conflict = ChangeSetConflicted::new(ChangeSetId::generate(), None, &paths);
        assert_eq!(conflict.paths.len(), ChangeSetConflicted::LISTED_PATHS);
        assert_eq!(conflict.conflicts, 1000);
    }

    #[test]
    fn an_answer_recorded_before_resolved_by_existed_still_decodes() {
        // An added optional field needs no new version.
        let old = serde_json::json!({ "approval_id": ApprovalRequestId::generate() });
        let denied: ApprovalDenied = serde_json::from_value(old).unwrap();
        assert_eq!(denied.resolved_by, None);
    }

    fn digest() -> ContentDigest {
        ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![7; 32]).unwrap()
    }

    #[test]
    fn every_variant_is_listed() {
        // `all_variants` feeds the catalog tests, so a variant missing from it
        // escapes them: `operation.authorized` did, until this test. The match
        // has no wildcard, so a new variant does not compile here until it has
        // an arm, and the count then fails until it is listed.
        fn ordinal(event: &DomainEvent) -> usize {
            match event {
                DomainEvent::SessionCreated(_) => 0,
                DomainEvent::UserMessageReceived(_) => 1,
                DomainEvent::TurnStarted(_) => 2,
                DomainEvent::ContextDemandPlanned(_) => 3,
                DomainEvent::RouteSelected(_) => 4,
                DomainEvent::ContextCompilationStarted(_) => 5,
                DomainEvent::ContextCompiled(_) => 6,
                DomainEvent::InferenceInvocationStarted(_) => 7,
                DomainEvent::InferenceInvocationCompleted(_) => 8,
                DomainEvent::ToolCallRequested(_) => 9,
                DomainEvent::OperationAuthorized(_) => 10,
                DomainEvent::OperationStarted(_) => 11,
                DomainEvent::OperationCompleted(_) => 12,
                DomainEvent::OperationFailed(_) => 13,
                DomainEvent::TaskStateUpdated(_) => 14,
                DomainEvent::AssistantMessageCompleted(_) => 15,
                DomainEvent::TurnCompleted(_) => 16,
                DomainEvent::CapabilityGrantIssued(_) => 17,
                DomainEvent::CapabilityGrantConsumed(_) => 18,
                DomainEvent::CapabilityGrantRevoked(_) => 19,
                DomainEvent::PolicyRuleCreated(_) => 20,
                DomainEvent::ApprovalRequested(_) => 21,
                DomainEvent::ApprovalGranted(_) => 22,
                DomainEvent::ApprovalDenied(_) => 23,
                DomainEvent::ApprovalExpired(_) => 24,
                DomainEvent::ApprovalCancelled(_) => 25,
                DomainEvent::WorkspaceTrustGranted(_) => 26,
                DomainEvent::WorkspaceTrustRevoked(_) => 27,
                DomainEvent::CapabilityDenied(_) => 28,
                DomainEvent::CapabilityApprovalRequired(_) => 29,
                DomainEvent::ProcessStarted(_) => 30,
                DomainEvent::ProcessEnded(_) => 31,
                DomainEvent::SandboxDenied(_) => 32,
                DomainEvent::TaskDeliverableProduced(_) => 33,
                DomainEvent::InferenceOutputRejected(_) => 34,
                DomainEvent::WorkspaceCreated(_) => 35,
                DomainEvent::WorkspaceEnded(_) => 36,
                DomainEvent::ChangeSetCreated(_) => 37,
                DomainEvent::ChangeSetPublishStarted(_) => 38,
                DomainEvent::ChangeSetPublished(_) => 39,
                DomainEvent::ChangeSetConflicted(_) => 40,
                DomainEvent::ChangeSetRejected(_) => 41,
                DomainEvent::PolicyRuleRevoked(_) => 42,
                DomainEvent::TurnResumed(_) => 43,
                DomainEvent::TurnWaiting(_) => 44,
                DomainEvent::KernelStarted(_) => 45,
                DomainEvent::KernelEnded(_) => 46,
                DomainEvent::KernelSnapshotCreated(_) => 47,
                DomainEvent::KernelRestored(_) => 48,
                DomainEvent::MemoryProposalCreated(_) => 49,
                DomainEvent::MemoryProposalRefused(_) => 50,
                DomainEvent::MemoryCurated(_) => 51,
                DomainEvent::MemoryCreated(_) => 52,
                DomainEvent::MemoryEvidenceAdded(_) => 53,
                DomainEvent::MemoryRelationAdded(_) => 54,
                DomainEvent::MemoryVerified(_) => 55,
                DomainEvent::MemoryRetracted(_) => 56,
                DomainEvent::MemorySuperseded(_) => 57,
                DomainEvent::MemoryExpired(_) => 58,
                DomainEvent::MemoryRetentionChanged(_) => 59,
                DomainEvent::MemoryForgotten(_) => 60,
                DomainEvent::MemoryScopeQuestionRaised(_) => 61,
                DomainEvent::MemoryScopeQuestionAnswered(_) => 62,
                DomainEvent::MemoryScopeQuestionWithdrawn(_) => 63,
                DomainEvent::MemoryConsolidationStarted(_) => 64,
                DomainEvent::MemoryConsolidationCompleted(_) => 65,
                DomainEvent::MemoryRecalled(_) => 66,
                DomainEvent::EmbeddingSpaceCreated(_) => 67,
                DomainEvent::MemoryIndexRebuilt(_) => 68,
                DomainEvent::SessionClosed(_) => 69,
                DomainEvent::ContextCheckpointCreated(_) => 70,
                DomainEvent::TaskCreated(_) => 71,
                DomainEvent::AgentAdmitted(_) => 72,
                DomainEvent::AgentStarted(_) => 73,
                DomainEvent::AgentEnded(_) => 74,
                DomainEvent::AgentResultRecorded(_) => 75,
                DomainEvent::BudgetAllocated(_) => 76,
                DomainEvent::BudgetReleased(_) => 77,
                DomainEvent::WorkingMemoryItemCreated(_) => 78,
                DomainEvent::WorkingMemoryItemExpired(_) => 79,
                DomainEvent::ChangeSetVerified(_) => 80,
                DomainEvent::AgentMessageSent(_) => 81,
                DomainEvent::AgentMessageRead(_) => 82,
                DomainEvent::ExtensionInstalled(_) => 83,
                DomainEvent::ExtensionEnabled(_) => 84,
                DomainEvent::ExtensionDisabled(_) => 85,
                DomainEvent::SkillActivated(_) => 86,
                DomainEvent::SkillReferenceLoaded(_) => 87,
                DomainEvent::IntegrationCatalogUpdated(_) => 88,
                DomainEvent::CredentialBindingRecorded(_) => 89,
                DomainEvent::CredentialBindingRevoked(_) => 90,
                DomainEvent::InferenceModelRecorded(_) => 91,
                DomainEvent::InferenceDeploymentRecorded(_) => 92,
                DomainEvent::InferenceDeploymentUnavailable(_) => 93,
                DomainEvent::InferenceCapabilityRecorded(_) => 94,
                DomainEvent::DeploymentHealthChanged(_) => 95,
                DomainEvent::RouteLeaseStarted(_) => 96,
                DomainEvent::RouteLeaseEnded(_) => 97,
                DomainEvent::SessionRoutePinned(_) => 98,
                DomainEvent::SessionRouteUnpinned(_) => 99,
                DomainEvent::InferenceCapabilityWithdrawn(_) => 100,
                DomainEvent::OperationDispatched(_) => 101,
                DomainEvent::OperationCancelled(_) => 102,
                DomainEvent::OperationUnknown(_) => 103,
                DomainEvent::OperationResolved(_) => 104,
                DomainEvent::CapabilityGrantExpired(_) => 105,
                DomainEvent::CapabilityGrantInvalidated(_) => 106,
                DomainEvent::RecoveryStarted(_) => 107,
                DomainEvent::RecoveryCompleted(_) => 108,
                DomainEvent::CapabilityGrantHeld(_) => 109,
                DomainEvent::CapabilityGrantReleased(_) => 110,
                DomainEvent::ExtensionPluginStarted(_) => 111,
                DomainEvent::ExtensionPluginHealthChanged(_) => 112,
                DomainEvent::ExtensionPluginStopped(_) => 113,
                DomainEvent::ApprovalPresented(_) => 114,
                DomainEvent::IntegrationCardRecorded(_) => 115,
                DomainEvent::RemoteTaskCreated(_) => 116,
                DomainEvent::RemoteTaskUpdated(_) => 117,
                DomainEvent::RemoteTaskEnded(_) => 118,
                DomainEvent::RemoteTaskMessageReceived(_) => 119,
                DomainEvent::RemoteTaskMessageSent(_) => 120,
                DomainEvent::SessionPaused(_) => 121,
                DomainEvent::SessionResumed(_) => 122,
                DomainEvent::SessionArchived(_) => 123,
                DomainEvent::SessionUnarchived(_) => 124,
                DomainEvent::SessionDeleted(_) => 125,
                DomainEvent::RuntimeCheckpointCreated(_) => 126,
                DomainEvent::PersonQuestionAsked(_) => 127,
                DomainEvent::PersonQuestionAnswered(_) => 128,
                DomainEvent::PersonQuestionWithdrawn(_) => 129,
                DomainEvent::KernelNamespaceDiscarded(_) => 130,
                DomainEvent::KernelDisplayProduced(_) => 131,
                DomainEvent::ProtectedPathAttempt(_) => 132,
                DomainEvent::EgressDenied(_) => 133,
                DomainEvent::EgressUsed(_) => 134,
                DomainEvent::SecretRevealRequested(_) => 135,
                DomainEvent::KernelEnvironmentRecorded(_) => 136,
                DomainEvent::IntegrationSignedIn(_) => 137,
                DomainEvent::IntegrationSignedOut(_) => 138,
                DomainEvent::TaskTainted(_) => 139,
                DomainEvent::WorkspaceInstructionAccepted(_) => 140,
                DomainEvent::WorkspaceInstructionChanged(_) => 141,
                DomainEvent::IntegrationSignInRequested(_) => 142,
                DomainEvent::IntegrationSignInDeclined(_) => 143,
                DomainEvent::ArtifactCollected(_) => 144,
                DomainEvent::IntegrationToolsAccepted(_) => 145,
                DomainEvent::IntegrationAccountChanged(_) => 146,
                DomainEvent::RestorePointTaken(_) => 147,
                DomainEvent::RestorePointClosed(_) => 148,
                DomainEvent::RestoreStarted(_) => 149,
                DomainEvent::WorkspaceRestored(_) => 150,
                DomainEvent::RestoreRolledBack(_) => 151,
                DomainEvent::RestorePointsExpired(_) => 152,
                DomainEvent::TaskContinuationHeld(_) => 153,
                DomainEvent::StoreRestored(_) => 154,
                DomainEvent::SessionReasoningSet(_) => 155,
                DomainEvent::ProgramTaskCreated(_) => 156,
                DomainEvent::ProgramTaskStarted(_) => 157,
                DomainEvent::ProgramTaskEnded(_) => 158,
                DomainEvent::ProgramConversationOpened(_) => 159,
                DomainEvent::ProgramTaskPaused(_) => 160,
                DomainEvent::ProgramStepEnded(_) => 161,
                DomainEvent::ProgramMessageReceived(_) => 162,
                DomainEvent::ProgramMessageSent(_) => 163,
                DomainEvent::ProgramPersonMessageSent(_) => 164,
                DomainEvent::ProgramSaid(_) => 165,
                DomainEvent::ProgramPlanned(_) => 166,
                DomainEvent::ProgramReported(_) => 167,
                DomainEvent::ProgramTaskExtended(_) => 168,
                DomainEvent::ProgramPersonMessageRead(_) => 169,
                DomainEvent::ProgramStepBegan(_) => 170,
                DomainEvent::ProgramQuestionSettled(_) => 171,
                DomainEvent::InferenceWaiting(_) => 172,
                DomainEvent::InferenceRefused(_) => 173,
                DomainEvent::InferenceNoted(_) => 174,
                DomainEvent::AssistantProgressRecorded(_) => 175,
                DomainEvent::SessionSpeedSet(_) => 176,
                DomainEvent::TurnMessageReceived(_) => 177,
                DomainEvent::TurnMessageHeard(_) => 178,
                DomainEvent::BrowserStarted(_) => 179,
                DomainEvent::BrowserNavigated(_) => 180,
                DomainEvent::BrowserLoaded(_) => 181,
                DomainEvent::BrowserTakenOver(_) => 182,
                DomainEvent::BrowserEnded(_) => 183,
                DomainEvent::TurnMessageWithdrawn(_) => 185,
                DomainEvent::SandboxCoverChanged(_) => 186,
                DomainEvent::SettingProposed(_) => 187,
                DomainEvent::SettingApplied(_) => 188,
                DomainEvent::SettingUndone(_) => 189,
                DomainEvent::SettingDismissed(_) => 190,
                DomainEvent::SettingBegun(_) => 191,
                DomainEvent::SettingStopped(_) => 192,
                DomainEvent::SettingChecked(_) => 193,
                DomainEvent::EditorServerForgotten(_) => 194,
                DomainEvent::SessionTitleSet(_) => 195,
            }
        }
        let listed: std::collections::BTreeSet<usize> =
            all_variants().iter().map(ordinal).collect();
        assert_eq!(listed.len(), 195);
    }

    // What a person is told of a cover that changed says what happened to which
    // paths and what it means, whichever they are and however many.
    #[test]
    fn a_changed_cover_is_told_in_a_persons_words() {
        let told = |outcome, covers: &[(&str, CoverKind)], reason: Option<&str>| {
            SandboxCoverChanged {
                process_id: ProcessId::generate(),
                operation_id: None,
                command: "npm run dev".into(),
                outcome,
                covers: covers
                    .iter()
                    .map(|(path, kind)| CoverChange {
                        path: (*path).to_owned(),
                        kind: *kind,
                    })
                    .collect(),
                count: 0,
                exposed_micros: 0,
                paused_micros: 0,
                reason: reason.map(str::to_owned),
                kept_in: Some("~/.local/share/oath/quarantine/x".into()),
            }
            .bounded()
            .words()
        };
        use CoverKind::{ReadOnly, Secret};
        for (outcome, covers, reason, words) in [
            (
                CoverOutcome::LaidAgain,
                &[(".env", Secret)][..],
                None,
                "`.env` was replaced while `npm run dev` was running. It cannot read it now, and \
                 may have before it was hidden again",
            ),
            (
                CoverOutcome::LaidAgain,
                &[(".env", Secret), ("keys", Secret), (".git", ReadOnly)],
                None,
                "`.env` and `keys` were replaced while `npm run dev` was running. It cannot read \
                 them now, and may have before they were hidden again; `.git` was replaced while \
                 `npm run dev` was running, which still cannot change it",
            ),
            (
                CoverOutcome::LeftReadable,
                &[(".env", Secret)],
                None,
                "`.env` was made while `npm run dev` was running, which can read it until it ends",
            ),
            (
                CoverOutcome::Hidden,
                &[("~/.cargo/credentials.toml", Secret)],
                None,
                "`~/.cargo/credentials.toml` was made while `npm run dev` was running. It cannot \
                 read it now, and may have before it was hidden",
            ),
            (
                CoverOutcome::Ended,
                &[],
                Some("it held `.git/config` open"),
                "`npm run dev` was ended: it held `.git/config` open",
            ),
            (
                CoverOutcome::NoLongerThere,
                &[(".env", Secret)],
                None,
                "`.env` was replaced while `npm run dev` was running, and is there no longer. It \
                 may have read it, or taken it to where it can",
            ),
            (
                CoverOutcome::MayBeOpen,
                &[(".env", Secret)],
                None,
                "`npm run dev` may still have `.env` open from the moment it was replaced, and \
                 read what you save there until it ends",
            ),
            (
                CoverOutcome::Hidden,
                &[("x", ReadOnly)],
                None,
                "`x` is another name of a file no program may change, and `npm run dev` cannot \
                 change it by that name either",
            ),
            (
                CoverOutcome::SetAside,
                &[(".vscode", ReadOnly)],
                None,
                "`.vscode` was replaced while `npm run dev` was running, which has ended. oath \
                 cannot tell whether you or the program put it there, so it was set aside. Nothing \
                 was deleted; if it is yours: move it back from ~/.local/share/oath/quarantine/x",
            ),
        ] {
            assert_eq!(told(outcome, covers, reason), words);
        }
        // A branch switched may replace any number.
        let names: Vec<String> = (0..30).map(|i| format!("{i}.pem")).collect();
        let many: Vec<(&str, CoverKind)> = names.iter().map(|n| (n.as_str(), Secret)).collect();
        let said = told(CoverOutcome::LaidAgain, &many, None);
        assert!(
            said.starts_with("`0.pem`, `1.pem`, `2.pem` and 17 more were replaced"),
            "{said}"
        );
        assert!(said.ends_with("; and 10 more paths alike"), "{said}");
    }

    // A message that was not cut off and a listing that changed no definition,
    // as every one written before these fields existed is, carry neither new
    // field and read back with their own bytes; one that was cut off, or that
    // changed a tool, names it; no schema version moves.
    #[test]
    fn a_message_not_cut_off_and_a_listing_that_changed_nothing_keep_their_bytes() {
        let message = AssistantMessageCompleted {
            content: ContentRef::inline("done").unwrap(),
            cut_off: false,
            cut_by: None,
            citations: Vec::new(),
            progress_of: None,
        };
        let older = serde_json::to_string(&message).unwrap();
        assert!(!older.contains("cut_off"), "{older}");
        let read: AssistantMessageCompleted = serde_json::from_str(&older).unwrap();
        assert_eq!(read, message);
        assert_eq!(serde_json::to_string(&read).unwrap(), older);
        let cut = AssistantMessageCompleted {
            cut_off: true,
            cut_by: None,
            ..message
        };
        assert_eq!(serde_json::to_value(&cut).unwrap()["cut_off"], true);
        assert_eq!(
            DomainEvent::AssistantMessageCompleted(cut).schema_version(),
            SchemaVersion::V1
        );

        let listing = IntegrationCatalogUpdated {
            extension_id: crate::ids::ExtensionId::generate(),
            identity: identity(),
            catalog_version: 3,
            listed: 4,
            added: 1,
            removed: 0,
            resources: 0,
            prompts: 0,
            changed: Vec::new(),
            changed_unnamed: 0,
        };
        let older = serde_json::to_string(&listing).unwrap();
        assert!(!older.contains("changed"), "{older}");
        let read: IntegrationCatalogUpdated = serde_json::from_str(&older).unwrap();
        assert_eq!(read, listing);
        assert_eq!(serde_json::to_string(&read).unwrap(), older);
        let changed = IntegrationCatalogUpdated {
            changed: vec!["create_issue".into()],
            ..listing
        };
        assert_eq!(
            serde_json::to_value(&changed).unwrap()["changed"],
            serde_json::json!(["create_issue"])
        );
        // A listing that changed more than it names counts the rest, absent
        // when it names them all.
        assert!(
            serde_json::to_value(&changed)
                .unwrap()
                .get("changed_unnamed")
                .is_none()
        );
        let more = IntegrationCatalogUpdated {
            changed_unnamed: 3,
            ..changed
        };
        assert_eq!(serde_json::to_value(&more).unwrap()["changed_unnamed"], 3);
    }

    // A patch's mark written before marks named their target names none and
    // reads back with its own bytes; one written now names the file each write
    // reached, and no event schema version moves.
    #[test]
    fn a_dispatch_mark_written_before_names_no_target_and_reads_back_byte_for_byte() {
        let older = format!(
            r#"{{"operation_id":"{}","files":[{{"path":"CLAUDE.md","before":"blake3:aa","after":"blake3:bb"}}]}}"#,
            OperationId::generate()
        );
        let read: OperationDispatched = serde_json::from_str(&older).unwrap();
        assert_eq!(read.files[0].target, None);
        assert_eq!(serde_json::to_string(&read).unwrap(), older);
        let now = OperationDispatched {
            files: vec![DispatchedFile {
                target: Some("AGENTS.md".into()),
                ..read.files[0].clone()
            }],
            ..read
        };
        let wire = serde_json::to_value(&now).unwrap();
        assert_eq!(wire["files"][0]["target"], "AGENTS.md");
        assert_eq!(
            serde_json::from_value::<OperationDispatched>(wire).unwrap(),
            now
        );
        assert_eq!(
            DomainEvent::OperationDispatched(now).schema_version(),
            SchemaVersion::V1
        );
    }

    // A patch's mark says which file it wrote by its target, so it may have
    // written a file only when the target is that file's path; a mark with no
    // target, written before targets were recorded or naming a file no one
    // path names, may have written any.
    #[test]
    fn a_patch_may_have_written_only_its_target_and_any_file_when_it_names_none() {
        let file = |target: Option<&str>| DispatchedFile {
            path: "CLAUDE.md".into(),
            before: Some("blake3:aa".into()),
            after: Some("blake3:bb".into()),
            target: target.map(Into::into),
        };
        let through_a_link = file(Some("AGENTS.md"));
        assert!(through_a_link.may_have_written("AGENTS.md"));
        assert!(
            !through_a_link.may_have_written("CLAUDE.md"),
            "the path a patch names is not what it wrote"
        );
        assert!(!through_a_link.may_have_written("docs/AGENTS.md"));
        assert!(!file(Some("docs/AGENTS.md")).may_have_written("AGENTS.md"));
        assert!(file(Some("docs/AGENTS.md")).may_have_written("docs/AGENTS.md"));
        assert!(!file(Some("notes.md")).may_have_written("AGENTS.md"));

        let unknown = file(None);
        for path in ["AGENTS.md", "docs/AGENTS.md", "CLAUDE.md"] {
            assert!(unknown.may_have_written(path), "{path}");
        }
    }

    // On a folder whose filesystem folds case or keeps 8.3 short names, the
    // target is spelled as the patch named it, so it is compared without regard
    // to case and a short name stands for any; each counts more, never less.
    #[test]
    fn a_target_spelled_in_another_case_or_as_a_short_name_still_counts() {
        let file = |target: &str| DispatchedFile {
            path: target.into(),
            before: None,
            after: Some("blake3:bb".into()),
            target: Some(target.into()),
        };
        assert!(file("agents.md").may_have_written("AGENTS.md"));
        assert!(file("Docs/Agents.MD").may_have_written("docs/AGENTS.md"));
        assert!(file("AGENTS~1.MD").may_have_written("AGENTS.md"));
        assert!(file("DOCS~1/AGENTS.md").may_have_written("docs/AGENTS.md"));
        assert!(file("docs/AGENT~12").may_have_written("docs/AGENTS.md"));
        // A short name stands for one component, never a different depth,
        // and a name that only looks like one is compared as written.
        assert!(!file("AGENTS~1.MD").may_have_written("docs/AGENTS.md"));
        assert!(!file("notes~draft.md").may_have_written("AGENTS.md"));
        assert!(!file("AB~CD.MD").may_have_written("AGENTS.md"));
        assert!(!file("LONGNAME~1.MD").may_have_written("AGENTS.md"));
        assert!(!file("~1.MD").may_have_written("AGENTS.md"));
        assert!(!file("AGENTS~.MD").may_have_written("AGENTS.md"));
        assert!(!file("AGENTS~1.LONG").may_have_written("AGENTS.md"));
    }

    // A target spelled in any way a case-folding or vfat folder takes to be
    // the file still counts: Unicode case folding (`ſ` folds to `s`), a name's
    // trailing dots or spaces, which vfat and exfat ignore, and any name outside
    // ASCII, which this host cannot fold; a different name still does not.
    #[test]
    fn a_target_a_folding_or_vfat_folder_takes_to_be_the_file_still_counts() {
        let file = |target: &str| DispatchedFile {
            path: target.into(),
            before: Some("blake3:aa".into()),
            after: Some("blake3:bb".into()),
            target: Some(target.into()),
        };
        for spelled in [
            "AGENT\u{17f}.md",
            "AGENTS.md.",
            "AGENTS.md ",
            "agents.MD. .",
            "AGENTS~1.MD.",
            "\u{c5}GENTS.md",
        ] {
            assert!(file(spelled).may_have_written("AGENTS.md"), "{spelled:?}");
        }
        assert!(file("docs./AGENTS.md").may_have_written("docs/AGENTS.md"));
        assert!(file("docs/AGENTS.md").may_have_written("d\u{f6}cs/AGENTS.md"));
        assert!(!file("notes.md.").may_have_written("AGENTS.md"));
        assert!(!file("AGENTS.md.bak").may_have_written("AGENTS.md"));
        assert!(!file("docs/AGENTS.md.").may_have_written("AGENTS.md"));
    }

    #[test]
    fn a_message_declares_the_artifacts_it_points_at() {
        // A reference names something in the ledger, and declaring an artifact
        // reference lets the writer refuse one that points at nothing.
        let artifact = ArtifactId::generate();
        let sent = DomainEvent::AgentMessageSent(AgentMessageSent {
            message_id: crate::ids::AgentMessageId::generate(),
            from_agent_id: AgentId::generate(),
            to_agent_id: AgentId::generate(),
            task_id: crate::ids::TaskId::generate(),
            r#type: crate::agent::MessageType::Status,
            body: "halfway".into(),
            references: vec![
                crate::agent::MessageReference::Event(EventId::generate()),
                crate::agent::MessageReference::Artifact(artifact),
            ],
            in_reply_to: None,
            priority: crate::agent::MessagePriority::Low,
        });
        assert_eq!(sent.referenced_artifacts(), vec![artifact]);
    }

    #[test]
    fn a_process_that_ended_declares_its_output_artifacts() {
        // An event that names an artifact declares it, so the writer can refuse
        // one that points at nothing.
        let stdout = ArtifactId::generate();
        let stderr = ArtifactId::generate();
        let ended = DomainEvent::ProcessEnded(ProcessEnded {
            by_person: false,
            limit_reached: None,
            process_id: ProcessId::generate(),
            status: ProcessStatus::Exited,
            exit_code: Some(1),
            stdout_artifact_id: Some(stdout),
            stderr_artifact_id: Some(stderr),
        });
        assert_eq!(ended.referenced_artifacts(), vec![stdout, stderr]);
    }

    #[test]
    fn the_emitted_event_set_is_complete() {
        // `all_variants` holds one of every event in the catalog; a new event
        // joins it and raises the count.
        assert_eq!(all_variants().len(), 195);
    }

    #[test]
    fn every_durable_identifier_matches_the_naming_rule() {
        // A durable identifier is two or more dot-separated segments of
        // lowercase letters, digits and underscores, as `family.subject.verb`.
        // The catalog is normative, so a typo here is a permanent ledger value.
        fn well_formed(name: &str) -> bool {
            let segments: Vec<&str> = name.split('.').collect();
            segments.len() >= 2
                && segments.iter().all(|s| {
                    !s.is_empty()
                        && s.chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                })
        }
        for event in all_variants() {
            let name = event.type_name();
            assert!(well_formed(name), "{name} does not match the name form");
        }
    }

    /// Every artifact identity anywhere in `value`.
    fn artifact_ids_in(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) if text.starts_with("artifact_") => {
                out.push(text.clone());
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    artifact_ids_in(item, out);
                }
            }
            serde_json::Value::Object(map) => {
                for item in map.values() {
                    artifact_ids_in(item, out);
                }
            }
            _ => {}
        }
    }

    // The ledger records every artifact an event's payload names, so the one
    // reference walk, which reads those records, keeps it. A payload naming one
    // that `referenced_artifacts` leaves out would let the collection at a
    // host's start remove what an event names. A memory's evidence is the one
    // exception: its artifacts are read from `memory_evidence`, which only a
    // session's deletion, removing them too, ever changes.
    #[test]
    fn every_artifact_a_payload_names_is_among_its_referenced_artifacts() {
        for event in all_variants() {
            let mut named = Vec::new();
            artifact_ids_in(&serde_json::to_value(&event).unwrap(), &mut named);
            let referenced: Vec<String> = event
                .referenced_artifacts()
                .iter()
                .map(ToString::to_string)
                .collect();
            let evidence: Vec<String> = match &event {
                DomainEvent::MemoryCreated(e) => e.evidence.iter().collect::<Vec<_>>(),
                DomainEvent::MemoryEvidenceAdded(e) => e.evidence.iter().collect(),
                _ => Vec::new(),
            }
            .into_iter()
            .filter_map(|e| match e.evidence {
                crate::memory::EvidenceRef::Artifact(id) => Some(id.to_string()),
                _ => None,
            })
            .collect();
            for id in named {
                assert!(
                    referenced.contains(&id) || evidence.contains(&id),
                    "{} names {id} and does not reference it",
                    event.type_name()
                );
            }
        }
    }

    #[test]
    fn the_catalog_matches_the_specification_exactly() {
        // The catalog is a closed set. These strings are the durable `type`
        // column values; changing one is a ledger migration, not a rename.
        let mut names: Vec<&str> = all_variants().iter().map(DomainEvent::type_name).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "agent.admitted",
                "agent.ended",
                "agent.message.read",
                "agent.message.sent",
                "agent.result.recorded",
                "agent.started",
                "approval.cancelled",
                "approval.denied",
                "approval.expired",
                "approval.granted",
                "approval.presented",
                "approval.requested",
                "artifact.collected",
                "browser.ended",
                "browser.loaded",
                "browser.navigated",
                "browser.started",
                "browser.taken_over",
                "budget.allocated",
                "budget.released",
                "capability.approval_required",
                "capability.denied",
                "capability.grant.consumed",
                "capability.grant.expired",
                "capability.grant.held",
                "capability.grant.invalidated",
                "capability.grant.issued",
                "capability.grant.released",
                "capability.grant.revoked",
                "changeset.conflicted",
                "changeset.created",
                "changeset.publish.started",
                "changeset.published",
                "changeset.rejected",
                "changeset.verified",
                "context.checkpoint.created",
                "context.compilation.started",
                "context.compiled",
                "context.demand.planned",
                "credential.binding.recorded",
                "credential.binding.revoked",
                "egress.denied",
                "egress.used",
                "extension.disabled",
                "extension.editor_server.forgotten",
                "extension.enabled",
                "extension.installed",
                "extension.plugin.health_changed",
                "extension.plugin.started",
                "extension.plugin.stopped",
                "inference.capability.recorded",
                "inference.capability.withdrawn",
                "inference.deployment.health.changed",
                "inference.deployment.recorded",
                "inference.deployment.unavailable",
                "inference.invocation.completed",
                "inference.invocation.started",
                "inference.model.recorded",
                "inference.noted",
                "inference.output.rejected",
                "inference.refused",
                "inference.route.lease.ended",
                "inference.route.lease.started",
                "inference.route.selected",
                "inference.waiting",
                "integration.account_changed",
                "integration.card.recorded",
                "integration.catalog.updated",
                "integration.sign_in.declined",
                "integration.sign_in.requested",
                "integration.signed_in",
                "integration.signed_out",
                "integration.tools.accepted",
                "kernel.display.produced",
                "kernel.ended",
                "kernel.environment.recorded",
                "kernel.namespace.discarded",
                "kernel.restored",
                "kernel.snapshot.created",
                "kernel.started",
                "memory.consolidation.completed",
                "memory.consolidation.started",
                "memory.created",
                "memory.curated",
                "memory.embedding_space.created",
                "memory.evidence.added",
                "memory.expired",
                "memory.forgotten",
                "memory.index.rebuilt",
                "memory.proposal.created",
                "memory.proposal.refused",
                "memory.recalled",
                "memory.relation.added",
                "memory.retention.changed",
                "memory.retracted",
                "memory.scope_question.answered",
                "memory.scope_question.raised",
                "memory.scope_question.withdrawn",
                "memory.superseded",
                "memory.verified",
                "operation.authorized",
                "operation.cancelled",
                "operation.completed",
                "operation.dispatched",
                "operation.failed",
                "operation.resolved",
                "operation.started",
                "operation.unknown",
                "policy.rule.created",
                "policy.rule.revoked",
                "process.ended",
                "process.started",
                "program_task.conversation.opened",
                "program_task.created",
                "program_task.ended",
                "program_task.extended",
                "program_task.message.received",
                "program_task.message.sent",
                "program_task.paused",
                "program_task.person_message.read",
                "program_task.person_message.sent",
                "program_task.planned",
                "program_task.question.settled",
                "program_task.reported",
                "program_task.said",
                "program_task.started",
                "program_task.step.began",
                "program_task.step.ended",
                "recovery.completed",
                "recovery.started",
                "remote_task.created",
                "remote_task.ended",
                "remote_task.message.received",
                "remote_task.message.sent",
                "remote_task.updated",
                "runtime.checkpoint.created",
                "sandbox.cover.changed",
                "sandbox.denied",
                "secret.reveal.requested",
                "session.archived",
                "session.assistant_message.completed",
                "session.assistant_progress.recorded",
                "session.closed",
                "session.created",
                "session.deleted",
                "session.paused",
                "session.question.answered",
                "session.question.asked",
                "session.question.withdrawn",
                "session.reasoning.set",
                "session.resumed",
                "session.route.pinned",
                "session.route.unpinned",
                "session.speed.set",
                "session.title.set",
                "session.unarchived",
                "session.user_message.received",
                "setting.applied",
                "setting.begun",
                "setting.checked",
                "setting.dismissed",
                "setting.proposed",
                "setting.stopped",
                "setting.undone",
                "skill.activated",
                "skill.reference.loaded",
                "store.restored",
                "task.continuation.held",
                "task.created",
                "task.deliverable.produced",
                "task.state.updated",
                "task.tainted",
                "tool.call.requested",
                "turn.completed",
                "turn.message.heard",
                "turn.message.received",
                "turn.message.withdrawn",
                "turn.resumed",
                "turn.started",
                "turn.waiting",
                "working_memory.item.created",
                "working_memory.item.expired",
                "workspace.created",
                "workspace.ended",
                "workspace.instruction.accepted",
                "workspace.instruction.changed",
                "workspace.protected_path.attempted",
                "workspace.restore.rolled_back",
                "workspace.restore.started",
                "workspace.restore_point.closed",
                "workspace.restore_point.expired",
                "workspace.restore_point.taken",
                "workspace.restored",
                "workspace.trust.granted",
                "workspace.trust.revoked",
            ]
        );
    }

    #[test]
    fn event_type_names_are_valid_and_unique() {
        let mut names = std::collections::BTreeSet::new();
        for event in all_variants() {
            let ty = event.event_type();
            assert!(
                names.insert(ty.as_str().to_owned()),
                "duplicate event type {ty}"
            );
            // The namespaces an event type may use, a closed list: a new one
            // is added here deliberately.
            assert!(
                matches!(
                    ty.namespace(),
                    "session"
                        | "turn"
                        | "task"
                        | "context"
                        | "inference"
                        | "tool"
                        | "operation"
                        | "capability"
                        | "approval"
                        | "policy"
                        | "workspace"
                        | "changeset"
                        | "process"
                        | "sandbox"
                        | "kernel"
                        | "memory"
                        // `agent.*`; budgets and working memory are durable
                        // objects of their own.
                        | "agent"
                        | "budget"
                        | "working_memory"
                        // `extension.*`; a skill's activation, an integration's
                        // catalog and a credential binding are durable objects
                        // of their own.
                        | "extension"
                        | "skill"
                        | "integration"
                        | "credential"
                        // A host's recovery at start is an object of its own,
                        // on the system stream.
                        | "recovery"
                        // A task delegated to a remote agent is a durable
                        // object of its own, not an agent's.
                        | "remote_task"
                        // And so is one given to a program this host runs.
                        | "program_task"
                        // A runtime checkpoint is a durable object of the session's
                        // runtime, not a context checkpoint.
                        | "runtime"
                        // A change of its person's settings that an agent proposed is a
                        // durable object of its own.
                        | "setting"
                        // The egress gateway's audit and a secret's reveal.
                        | "egress"
                        | "secret"
                        // The collection at start of the artifacts nothing
                        // references, an act on artifacts as such.
                        | "artifact"
                        // A person's restore of the whole store from a backup,
                        // an act on the store as such.
                        | "store"
                        // A browser the host runs for an agent.
                        | "browser"
                ),
                "unexpected namespace {:?}",
                ty.namespace()
            );
        }
    }

    #[test]
    fn every_variant_round_trips_through_its_wire_form() {
        for event in all_variants() {
            let json = serde_json::to_string(&event).unwrap();
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(
                value["type"].as_str().unwrap(),
                event.type_name(),
                "the serde tag must equal the stored type name"
            );
            assert_eq!(serde_json::from_str::<DomainEvent>(&json).unwrap(), event);
        }
    }

    // A process chooses how long the paths it plants are, so an attempt is
    // bounded in bytes as well as in paths: sixty-four paths and as many
    // directories, each thousands of characters, many of them escaped, stay
    // well within the store's 64 KiB, each path keeping its end, and `count`
    // still counting every one.
    #[test]
    fn a_protected_path_attempt_stays_within_an_events_bound_however_long_its_paths() {
        let long = |n: usize| format!("{}{n}/.git", "\u{1}a/".repeat(2000));
        let found: Vec<ProtectedPathFound> = (0..100)
            .map(|n| ProtectedPathFound {
                path: long(n),
                kind: ProtectedPathKind::Git,
                outcome: QuarantineOutcome::Moved,
            })
            .collect();
        let restored: Vec<String> = (0..100).map(long).collect();
        let attempt = ProtectedPathAttempt::new(
            ProcessId::generate(),
            WorkspaceId::generate(),
            Some(OperationId::generate()),
            &found,
        )
        .with_modes_restored(&restored)
        .with_incomplete(true);
        let encoded =
            serde_json::to_string(&DomainEvent::ProtectedPathAttempt(attempt.clone())).unwrap();
        assert!(encoded.len() < 56 * 1024, "{} bytes", encoded.len());
        assert_eq!(attempt.count, 100);
        assert!(!attempt.paths.is_empty());
        assert!(attempt.paths.len() <= ProtectedPathAttempt::LISTED_PATHS);
        assert!(!attempt.modes_restored.is_empty());
        for path in &attempt.paths {
            assert!(path.path.chars().count() <= ProtectedPathAttempt::PATH_CHARS);
            assert!(path.path.ends_with("/.git") && path.path.contains('…'));
        }
        // A short path is kept whole.
        let short = ProtectedPathAttempt::new(
            ProcessId::generate(),
            WorkspaceId::generate(),
            None,
            &[ProtectedPathFound {
                path: "sub/.git".into(),
                kind: ProtectedPathKind::Git,
                outcome: QuarantineOutcome::Moved,
            }],
        );
        assert_eq!(short.paths[0].path, "sub/.git");
    }

    // `incomplete` is additive: an attempt recorded before it reads back as a
    // complete walk, and writes back byte for byte.
    #[test]
    fn a_protected_path_attempt_recorded_before_incomplete_reads_back_byte_for_byte() {
        let old = serde_json::json!({
            "process_id": ProcessId::generate(),
            "workspace_id": WorkspaceId::generate(),
            "paths": [{"path": "sub/.git", "kind": "GIT", "outcome": "MOVED"}],
            "count": 1,
            "modes_restored": ["sub"],
        });
        let text = serde_json::to_string(&old).unwrap();
        let attempt: ProtectedPathAttempt = serde_json::from_str(&text).unwrap();
        assert!(!attempt.incomplete);
        assert_eq!(serde_json::to_string(&attempt).unwrap(), text);
    }

    #[test]
    fn a_sandbox_denial_recorded_before_plugins_could_be_refused_reads_back_byte_for_byte() {
        // The agent and task became optional and the extension and run were
        // added, additively, so a refusal recorded before decodes unchanged and
        // serializes to the bytes it was recorded as.
        let (agent, task, operation) = (
            AgentId::generate(),
            TaskId::generate(),
            OperationId::generate(),
        );
        let old = format!(
            r#"{{"type":"sandbox.denied","data":{{"agent_id":"{agent}","task_id":"{task}","backend":"BUBBLEWRAP","reason":"RESTRICTION_UNAVAILABLE","operation_id":"{operation}"}}}}"#
        );
        let event: DomainEvent = serde_json::from_str(&old).unwrap();
        let DomainEvent::SandboxDenied(denied) = &event else {
            panic!("{event:?}")
        };
        assert_eq!(denied.agent_id, Some(agent));
        assert_eq!(denied.task_id, Some(task));
        assert_eq!(denied.extension_id, None);
        assert_eq!(denied.plugin_instance_id, None);
        assert!(denied.names_one_subject());
        assert_eq!(serde_json::to_string(&event).unwrap(), old);
    }

    #[test]
    fn a_sandbox_denial_names_an_agent_and_its_task_or_an_extension_and_never_both() {
        // A runtime plugin's refused run names its extension, and its run once
        // recorded; an agent's names the agent and task.
        let agent = SandboxDenied {
            agent_id: Some(AgentId::generate()),
            task_id: Some(TaskId::generate()),
            backend: SandboxBackendKind::Bubblewrap,
            reason: SandboxDenialReason::RestrictionUnavailable,
            spec_digest: None,
            operation_id: Some(OperationId::generate()),
            extension_id: None,
            plugin_instance_id: None,
        };
        let plugin = SandboxDenied {
            agent_id: None,
            task_id: None,
            operation_id: None,
            extension_id: Some(crate::ids::ExtensionId::generate()),
            plugin_instance_id: Some(crate::ids::PluginInstanceId::generate()),
            ..agent.clone()
        };
        assert!(agent.names_one_subject());
        assert!(plugin.names_one_subject());
        assert!(
            SandboxDenied {
                plugin_instance_id: None,
                ..plugin.clone()
            }
            .names_one_subject(),
            "a new run, not yet recorded, names its extension alone"
        );
        for broken in [
            SandboxDenied {
                extension_id: plugin.extension_id,
                ..agent.clone()
            },
            SandboxDenied {
                task_id: None,
                ..agent.clone()
            },
            SandboxDenied {
                agent_id: None,
                ..agent.clone()
            },
            SandboxDenied {
                extension_id: None,
                ..plugin.clone()
            },
            SandboxDenied {
                operation_id: Some(OperationId::generate()),
                ..plugin.clone()
            },
            SandboxDenied {
                plugin_instance_id: plugin.plugin_instance_id,
                ..agent.clone()
            },
        ] {
            assert!(!broken.names_one_subject(), "{broken:?}");
        }
        let json = serde_json::to_value(DomainEvent::SandboxDenied(plugin)).unwrap();
        assert!(json["data"].get("agent_id").is_none(), "{json}");
        assert!(json["data"].get("task_id").is_none(), "{json}");
    }

    #[test]
    fn a_rule_created_before_approved_by_existed_still_decodes() {
        // `policy.rule.created` was first written without `approved_by`. Those
        // payloads must read back as rules no approval made.
        let old = serde_json::json!({
            "type": "policy.rule.created",
            "data": {
                "rule_id": PolicyRuleId::generate(),
                "scope": { "kind": "GLOBAL" },
                "effect": "DENY",
                "matcher": {
                    "capability": "network.connect",
                    "resource": { "kind": "ANY" }
                },
                "constraints": {
                    "max_bytes": null,
                    "max_operations": null,
                    "read_only": false,
                    "rate_limit_per_minute": null
                },
                "source": "USER",
                "priority": 0,
                "trusted": true
            }
        });
        let DomainEvent::PolicyRuleCreated(created) =
            serde_json::from_value::<DomainEvent>(old).expect("decodes")
        else {
            panic!("a policy rule event");
        };
        assert_eq!(created.approved_by, None);
    }

    #[test]
    fn oversized_content_cannot_be_inlined() {
        let big = "x".repeat(MAX_INLINE_CONTENT_BYTES + 1);
        let err = ContentRef::inline(&big).unwrap_err();
        assert!(matches!(err, crate::DomainError::TooLarge { .. }));
        // The only way to record it is through the artifact store.
        let artifact = ArtifactId::generate();
        let reference = ContentRef::artifact(artifact, "8193 bytes of output").unwrap();
        assert_eq!(reference.artifact_id(), Some(artifact));
    }

    #[test]
    fn exactly_at_the_limit_is_allowed() {
        let exact = "x".repeat(MAX_INLINE_CONTENT_BYTES);
        assert!(ContentRef::inline(exact).is_ok());
    }

    #[test]
    fn payload_artifacts_are_discoverable() {
        let artifact = ArtifactId::generate();
        let event = DomainEvent::OperationCompleted(OperationCompleted {
            operation_id: OperationId::generate(),
            observation: ContentRef::artifact(artifact, "1200 lines").unwrap(),
            sources: Vec::new(),
            evidence_authority: None,
        });
        assert_eq!(event.referenced_artifacts(), vec![artifact]);

        let inline = DomainEvent::OperationCompleted(OperationCompleted {
            operation_id: OperationId::generate(),
            observation: ContentRef::inline("ok").unwrap(),
            sources: Vec::new(),
            evidence_authority: None,
        });
        assert!(inline.referenced_artifacts().is_empty());
    }

    #[test]
    fn an_ambiguous_operation_outcome_is_representable() {
        // `OperationFailed` must be able to say "I do not know", rather than
        // forcing an ambiguous outcome into a definite failure.
        let event = DomainEvent::OperationFailed(OperationFailed {
            operation_id: OperationId::generate(),
            status: OperationStatus::Unknown,
            error: "timeout".into(),
        });
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["data"]["status"], "UNKNOWN");
    }

    #[test]
    fn a_deletion_names_its_runs_only_while_they_fit_and_always_counts_them() {
        // As built: the tombstone holds every run; the event says how many and
        // the span they lie in, and the runs themselves up to a bound, so a
        // long session's deletion is never refused for its event's size.
        use crate::checkpoint::GlobalSeqRange;
        let seq = crate::event::GlobalSeq::new;
        let runs = |n: u64| GlobalSeqRange::covering((0..n).map(|i| seq(2 * i + 1)));
        let session = SessionId::generate();
        let by = crate::principal::LOCAL_USER;

        let few = runs(3);
        let carried = SessionDeleted::new(session, by, &few);
        assert_eq!(carried.range_count, 3);
        assert_eq!(carried.span, GlobalSeqRange::new(seq(1), seq(5)));
        assert_eq!(carried.removed.as_deref(), Some(few.as_slice()));

        let at_bound = runs(SessionDeleted::MAX_INLINE_RANGES as u64);
        assert!(
            SessionDeleted::new(session, by, &at_bound)
                .removed
                .is_some()
        );

        let many = runs(SessionDeleted::MAX_INLINE_RANGES as u64 + 1);
        let summarized = SessionDeleted::new(session, by, &many);
        assert_eq!(summarized.range_count, many.len() as u64);
        assert_eq!(
            summarized.span,
            GlobalSeqRange::new(seq(1), seq(2 * many.len() as u64 - 1))
        );
        assert_eq!(summarized.removed, None, "the tombstone holds them");
        let wire = serde_json::to_value(&summarized).unwrap();
        assert!(wire.get("removed").is_none(), "{wire}");
        assert_eq!(
            serde_json::from_value::<SessionDeleted>(wire).unwrap(),
            summarized
        );

        let nothing = SessionDeleted::new(session, by, &[]);
        assert_eq!((nothing.range_count, nothing.span), (0, None));
    }

    #[test]
    fn a_restart_a_person_asked_for_names_who_and_no_other_ending_does() {
        // A restart is recorded with who asked; `requested_by` is additive, so
        // an ending written before it existed still decodes, naming no one.
        let kernel = KernelId::generate();
        let requested = KernelEnded::requested(kernel, crate::principal::LOCAL_USER);
        assert_eq!(requested.reason, KernelEndReason::Requested);
        assert!(requested.is_well_formed());
        assert!(KernelEnded::new(kernel, KernelEndReason::Crashed).is_well_formed());
        assert!(!KernelEnded::new(kernel, KernelEndReason::Requested).is_well_formed());
        let mut named = KernelEnded::new(kernel, KernelEndReason::Shutdown);
        named.requested_by = Some(crate::principal::LOCAL_USER);
        assert!(
            !named.is_well_formed(),
            "only a person's restart names a person"
        );

        let wire =
            serde_json::to_value(KernelEnded::new(kernel, KernelEndReason::Shutdown)).unwrap();
        assert!(wire.get("requested_by").is_none(), "{wire}");
        let older = serde_json::json!({"kernel_id": kernel, "reason": "RESTARTED"});
        assert_eq!(
            serde_json::from_value::<KernelEnded>(older).unwrap(),
            KernelEnded::new(kernel, KernelEndReason::Restarted)
        );
    }

    #[test]
    fn a_display_declares_every_representation_and_carries_its_text_bounded() {
        // Each representation is an artifact the event declares, so the history
        // retains it, and the plain-text form is inline only up to its bound.
        use crate::kernel::{DisplayMediaType, DisplayRepresentation};
        let png = ArtifactId::generate();
        let text = ArtifactId::generate();
        let long = "x".repeat(KernelDisplayProduced::TEXT_CHARS + 10);
        let display = KernelDisplayProduced::new(
            KernelId::generate(),
            OperationId::generate(),
            3,
            vec![
                DisplayRepresentation {
                    media_type: DisplayMediaType::ImagePng,
                    size: 10,
                    artifact_id: png,
                },
                DisplayRepresentation {
                    media_type: DisplayMediaType::TextPlain,
                    size: long.len() as u64,
                    artifact_id: text,
                },
            ],
            Some(&long),
        );
        assert_eq!(
            DomainEvent::KernelDisplayProduced(display.clone()).referenced_artifacts(),
            vec![png, text]
        );
        let kept = display.text.as_deref().unwrap();
        assert_eq!(kept.chars().count(), KernelDisplayProduced::TEXT_CHARS + 1);
        assert!(kept.ends_with('…'));
        let short = KernelDisplayProduced::new(
            KernelId::generate(),
            OperationId::generate(),
            0,
            Vec::new(),
            Some("42"),
        );
        assert_eq!(short.text.as_deref(), Some("42"));
        let none = KernelDisplayProduced::new(
            KernelId::generate(),
            OperationId::generate(),
            0,
            Vec::new(),
            None,
        );
        let wire = serde_json::to_value(&none).unwrap();
        assert!(wire.get("text").is_none(), "{wire}");
    }

    // `turn.waiting`'s `integration_id`, `integration.catalog.updated`'s counts
    // and a person's message's `integration_prompt` are additive, so a record
    // written before they existed reads back as it was and is written back
    // without them; a taint's event carries its record's fields.
    #[test]
    fn the_integration_fields_are_additive_and_a_taint_carries_its_record() {
        let turn = crate::ids::TurnId::generate();
        let older = serde_json::json!({"turn_id": turn, "approval_ids": []});
        let waiting: TurnWaiting = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(waiting.integration_id, None);
        assert_eq!(serde_json::to_value(&waiting).unwrap(), older);
        let extension = crate::ids::ExtensionId::generate();
        let catalog = serde_json::json!({
            "extension_id": extension,
            "identity": {"class": "EXTERNAL_INTEGRATION", "publisher": "acme",
                         "name": "github", "version": "1",
                         "digest": "blake3:0101010101010101010101010101010101010101010101010101010101010101"},
            "catalog_version": 3, "listed": 4, "added": 1, "removed": 0,
        });
        let updated: IntegrationCatalogUpdated = serde_json::from_value(catalog.clone()).unwrap();
        assert_eq!((updated.resources, updated.prompts), (0, 0));
        assert_eq!(serde_json::to_value(&updated).unwrap(), catalog);
        let message = serde_json::json!({"content": {"kind": "INLINE", "text": "hi"}});
        let received: UserMessageReceived = serde_json::from_value(message.clone()).unwrap();
        assert!(received.integration_prompt.is_none());
        assert_eq!(serde_json::to_value(&received).unwrap(), message);
        let taint = crate::task::TaskTaint {
            task_id: crate::ids::TaskId::generate(),
            kind: crate::task::TaintKind::PrivateData,
            source: crate::task::TaintSource::Integration(extension),
            operation_id: Some(OperationId::generate()),
            from_task_id: None,
            tainted_at: Timestamp::UNIX_EPOCH,
        };
        let tainted = TaskTainted::from(&taint);
        assert_eq!(
            (
                tainted.task_id,
                tainted.source.clone(),
                tainted.operation_id
            ),
            (taint.task_id, taint.source, taint.operation_id)
        );
        let wire = serde_json::to_value(&tainted).unwrap();
        assert_eq!(wire["kind"], "PRIVATE_DATA");
        assert!(wire.get("from_task_id").is_none(), "{wire}");
        // A prompt its person invoked names no operation: absent from the wire,
        // and read back absent.
        let prompted = TaskTainted {
            operation_id: None,
            ..tainted
        };
        let wire = serde_json::to_value(&prompted).unwrap();
        assert!(wire.get("operation_id").is_none(), "{wire}");
        assert_eq!(
            serde_json::from_value::<TaskTainted>(wire).unwrap(),
            prompted
        );
    }

    // A turn's end written before these fields existed, with neither an ending
    // nor a usage, and a recovery's start with no previous host's last sign of
    // life, read back with their own bytes; the new fields are additive, and no
    // schema version moves.
    #[test]
    fn a_turns_end_and_a_recoverys_start_written_before_keep_their_bytes() {
        let turn = TurnId::generate();
        let older = format!(r#"{{"turn_id":"{turn}","status":"FAILED","outcome":"INTERRUPTED"}}"#);
        let read: TurnCompleted = serde_json::from_str(&older).unwrap();
        assert_eq!(read.ending, None);
        assert_eq!(read.usage, None);
        assert_eq!(serde_json::to_string(&read).unwrap(), older);
        assert_eq!(read, TurnCompleted::plain(turn, LoopOutcome::Interrupted));
        let older = "{}";
        let read: RecoveryStarted = serde_json::from_str(older).unwrap();
        assert_eq!(read, RecoveryStarted::default());
        assert_eq!(serde_json::to_string(&read).unwrap(), older);
        let named = RecoveryStarted {
            previous_host_last_alive_at: Some(Timestamp::UNIX_EPOCH),
        };
        let text = serde_json::to_string(&named).unwrap();
        assert!(text.contains("previous_host_last_alive_at"), "{text}");
        assert_eq!(
            serde_json::from_str::<RecoveryStarted>(&text).unwrap(),
            named
        );
        assert_eq!(
            DomainEvent::RecoveryStarted(named).schema_version(),
            SchemaVersion::V1
        );
        let ended = TurnCompleted {
            ending: Some(crate::session::TurnEnding::new("the host stopped")),
            ..TurnCompleted::plain(TurnId::generate(), LoopOutcome::Interrupted)
        };
        let text = serde_json::to_string(&ended).unwrap();
        assert!(
            text.contains(r#""ending":{"detail":"the host stopped"}"#),
            "{text}"
        );
        assert!(!text.contains("usage"), "{text}");
        assert_eq!(serde_json::from_str::<TurnCompleted>(&text).unwrap(), ended);
        assert_eq!(
            DomainEvent::TurnCompleted(ended).schema_version(),
            SchemaVersion::V1
        );
    }

    // A turn's end holds together: its status is its outcome's, a turn that
    // completed explains nothing, attempts are a failure's, a host's last sign
    // of life an interruption's, and what it carries holds within its bounds.
    #[test]
    fn a_turns_end_says_why_only_where_it_has_something_to_explain() {
        let turn = TurnId::generate();
        let with = |outcome: LoopOutcome, ending: crate::session::TurnEnding| TurnCompleted {
            ending: Some(ending),
            ..TurnCompleted::plain(turn, outcome)
        };
        let attempt = crate::session::TurnAttempt::new(
            crate::ids::DeploymentId::generate(),
            "box",
            Some("127.0.0.1"),
            crate::inference::RetryReason::NotFound,
            Some("model not found"),
        );
        for outcome in LoopOutcome::all()
            .iter()
            .copied()
            .filter(|o| o.is_terminal())
        {
            assert!(
                TurnCompleted::plain(turn, outcome).validate().is_ok(),
                "{outcome:?}"
            );
        }
        let mut wrong = TurnCompleted::plain(turn, LoopOutcome::Failed);
        wrong.status = TurnStatus::Completed;
        assert!(wrong.validate().is_err(), "a status is its outcome's");
        for outcome in [LoopOutcome::TurnComplete, LoopOutcome::TaskComplete] {
            assert!(
                with(outcome, crate::session::TurnEnding::new("done"))
                    .validate()
                    .is_err(),
                "{outcome:?} has nothing to explain"
            );
        }
        for outcome in [
            LoopOutcome::Failed,
            LoopOutcome::Cancelled,
            LoopOutcome::Refused,
            LoopOutcome::BudgetExhausted,
            LoopOutcome::PolicyBlocked,
            LoopOutcome::Interrupted,
        ] {
            assert!(
                with(outcome, crate::session::TurnEnding::new("why"))
                    .validate()
                    .is_ok(),
                "{outcome:?}"
            );
        }
        let mut failed = crate::session::TurnEnding::new("every deployment failed");
        failed.attempts = vec![attempt];
        assert!(with(LoopOutcome::Failed, failed.clone()).validate().is_ok());
        assert!(
            with(LoopOutcome::Cancelled, failed.clone())
                .validate()
                .is_err(),
            "attempts are a failure's"
        );
        failed.attempts[0].endpoint_host = Some("box/v1?key=1".into());
        assert!(
            with(LoopOutcome::Failed, failed).validate().is_err(),
            "the ending's own rules hold"
        );
        let mut stopped = crate::session::TurnEnding::new("the daemon stopped");
        stopped.host_last_alive_at = Some(Timestamp::UNIX_EPOCH);
        assert!(
            with(LoopOutcome::Interrupted, stopped.clone())
                .validate()
                .is_ok()
        );
        assert!(
            with(LoopOutcome::Failed, stopped).validate().is_err(),
            "a host's last sign of life is an interruption's"
        );
        let mut bounded = crate::session::TurnEnding::new("cost reached its limit");
        bounded.bound = Some(crate::session::TurnBound::Cost);
        let reached = with(LoopOutcome::BudgetExhausted, bounded.clone());
        assert!(reached.validate().is_ok());
        assert_eq!(
            serde_json::to_value(&reached).unwrap()["ending"]["bound"],
            "COST"
        );
        assert!(
            with(LoopOutcome::Failed, bounded).validate().is_err(),
            "a bound is one reached"
        );
        let unpriced_cost = TurnCompleted {
            usage: Some(crate::session::TurnUsage {
                input_tokens: 1,
                output_tokens: 1,
                reasoning_tokens: None,
                thinking_tokens: None,
                cached_input_tokens: None,
                cache_write_tokens: None,
                cost_micros: Some(0),
                priced: crate::session::Priced::Unpriced,
                invocations: 1,
                context: None,
            }),
            ..TurnCompleted::plain(turn, LoopOutcome::TurnComplete)
        };
        assert!(
            unpriced_cost.validate().is_err(),
            "the usage's own rules hold"
        );
    }

    // A task held for its person names the task, the interrupted turn, why, how
    // long its host was down where measured, and how many in a row; its durable
    // identifier is `task.continuation.held`.
    #[test]
    fn a_held_task_names_why_and_how_long_its_host_was_down() {
        let held = TaskContinuationHeld {
            task_id: crate::ids::TaskId::generate(),
            turn_id: TurnId::generate(),
            reason: crate::session::ContinuationHeldReason::InterruptedRepeatedly,
            down_seconds: None,
            in_a_row: 3,
            backup_taken_at: None,
        };
        let wire = serde_json::to_value(&held).unwrap();
        assert_eq!(wire["reason"], "INTERRUPTED_REPEATEDLY");
        assert!(wire.get("down_seconds").is_none(), "{wire}");
        assert_eq!(
            serde_json::from_value::<TaskContinuationHeld>(wire).unwrap(),
            held
        );
        let event = DomainEvent::TaskContinuationHeld(held);
        assert_eq!(event.type_name(), "task.continuation.held");
        assert!(event.referenced_artifacts().is_empty());
    }

    // A restore's record names the backup by its manifest's account alone, its
    // version a person's file's words kept short and free of control
    // characters; a hold recorded before a hold named its backup reads back
    // with no backup's time.
    #[test]
    fn a_restores_record_keeps_the_backups_version_bounded_and_a_hold_names_its_backup() {
        let taken = Timestamp::parse_rfc3339("2026-11-01T09:30:00Z").unwrap();
        let restored =
            StoreRestored::new(taken, &format!("0.4\u{1b}[2J{}", "9".repeat(500)), 45, true);
        assert!(!restored.backup_oath_version.contains('\u{1b}'));
        assert!(restored.backup_oath_version.starts_with("0.4[2J"));
        assert_eq!(
            restored.backup_oath_version.chars().count(),
            StoreRestored::VERSION_CHARS
        );
        let event = DomainEvent::StoreRestored(restored.clone());
        assert_eq!(event.type_name(), "store.restored");
        assert!(event.referenced_artifacts().is_empty());
        assert_eq!(
            serde_json::from_value::<StoreRestored>(serde_json::to_value(&restored).unwrap())
                .unwrap(),
            restored
        );
        let older = serde_json::json!({
            "task_id": crate::ids::TaskId::generate(),
            "turn_id": TurnId::generate(),
            "reason": "DOWN_TOO_LONG",
            "in_a_row": 1,
        });
        let held: TaskContinuationHeld = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(held.backup_taken_at, None);
        assert_eq!(serde_json::to_value(&held).unwrap(), older);
        let named = TaskContinuationHeld {
            reason: crate::session::ContinuationHeldReason::Restored,
            backup_taken_at: Some(taken),
            ..held
        };
        let wire = serde_json::to_value(&named).unwrap();
        assert_eq!(wire["reason"], "RESTORED");
        assert_eq!(wire["backup_taken_at"], serde_json::json!(taken));
    }
}
