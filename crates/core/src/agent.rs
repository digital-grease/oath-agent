//! Agent profiles, instances, and lineage.
//!
//! Principal, profile, instance, task, session, grant, and lineage are separate
//! identity dimensions and must not be collapsed. The root agent is an ordinary
//! [`AgentInstance`]; it differs by lineage and grant scope, not by having a
//! separate runtime implementation.
//!
//! Profiles request inference *capabilities*, never current model names. A
//! model is never hardcoded into a reusable profile, so [`AgentProfile`]
//! carries [`crate::inference::InferenceRequirements`] and no model identity at
//! all.

use serde::{Deserialize, Serialize};

use crate::capability::{Capability, DelegationPolicy};
use crate::ids::{
    AgentId, AgentMessageId, AgentProfileId, AgentResultId, ArtifactId, BudgetId, ChangeSetId,
    EventId, FindingId, MemoryProposalId, PrincipalId, SessionId, TaskId, WorkspaceId,
};
use crate::inference::InferenceRequirements;
use crate::memory::EvidenceRef;
use crate::time::Timestamp;

/// What information behaviour an agent is playing.
///
/// These define information and task behaviour, not fictional personas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum EpistemicRole {
    /// Gathers information without changing anything.
    Explorer,
    /// Makes changes.
    Implementer,
    /// Assesses work against requirements.
    Reviewer,
    /// Independently establishes whether a claim holds.
    Verifier,
    /// Combines independent conclusions.
    Synthesizer,
    /// Decomposes and coordinates.
    Orchestrator,
}

/// Whether a profile version may be used to create new instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProfileStatus {
    /// Usable.
    Active,
    /// Superseded by a later version; existing instances keep running.
    Deprecated,
    /// Must not be used.
    Withdrawn,
}

/// The maximum authority any instance of a profile may hold.
///
/// A ceiling is not a grant. It bounds what the effective-grant intersection can
/// produce and cannot itself authorize anything.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityCeiling {
    /// The capabilities an instance may hold at most. Empty means none.
    pub allowed: Vec<Capability>,
    /// Whether and how far instances may delegate.
    pub delegation: DelegationPolicy,
}

/// A reusable, versioned agent behavioural definition.
///
/// Profiles are immutable once used in a run; a change creates a new version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentProfile {
    /// Stable identity of this profile *version*.
    pub id: AgentProfileId,
    /// Stable name shared across versions, e.g. `security-reviewer`.
    pub name: String,
    /// Monotonic version within `name`.
    pub version: u32,
    /// What the profile is for, in prose. Never consulted for authorization.
    pub role: String,
    /// The information behaviour instances play.
    pub epistemic_role: EpistemicRole,
    /// What inference the profile needs, expressed as capabilities.
    pub inference_requirements: InferenceRequirements,
    /// The most authority any instance may hold.
    pub capability_ceiling: CapabilityCeiling,
    /// Whether the profile may be used.
    pub status: ProfileStatus,
    /// When this version was recorded.
    pub created_at: Timestamp,
    /// The profile's instructions, each an artifact of its text, compiled as
    /// the profile's own fragment below the task record and never authority.
    /// Empty for a profile with none, and then left out of the serialization,
    /// so a profile recorded before profiles carried instructions reads back
    /// as it was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instruction_refs: Vec<crate::ids::ArtifactId>,
    // A profile could also carry `skill_refs`, `delegation_policy`,
    // `memory_policy`, and `context_policy`; none is built. Skills are not a
    // profile's: the host offers skills to the root agent from its catalog,
    // never through a profile, and a child's come from its delegation's
    // `ContextSpec`, never its profile, so `skill_refs` stays unbuilt.
    // Delegation is already expressed, inside `capability_ceiling`, because
    // delegability is an authority question rather than a behavioural one.
    // Memory and context policy are the host's, and `HarnessPolicy`'s where a
    // person adopted one, not a profile's.
    //
    // All are absent rather than stubbed, so no code can start depending on a
    // guess about their shape.
}

/// The longest instructions a profile may carry, in bytes.
///
/// **Provisional**: a profile's instructions are compiled into every context
/// its agent is given, mandatory, so they must stay small beside a window;
/// eight kibibytes holds a role's working rules and examples with room to
/// spare.
pub const MAX_PROFILE_INSTRUCTION_BYTES: usize = 8 * 1024;

/// What a profile file declares, and what an evaluation variant carries to try
/// a version before anyone adopts it: everything that makes a profile version
/// what it is, without the identity and the time a store gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDefinition {
    /// The profile's name.
    pub name: String,
    /// Its version.
    pub version: u32,
    /// What it is for, in prose. Never consulted for authorization.
    pub role: String,
    /// The information behaviour its instances play.
    pub epistemic_role: EpistemicRole,
    /// The most authority any instance may hold: capability names.
    #[serde(default)]
    pub capability_ceiling: Vec<Capability>,
    /// What inference it needs, as capabilities, never a model's name.
    #[serde(default)]
    pub inference_requirements: InferenceRequirements,
    /// Its instructions, at most [`MAX_PROFILE_INSTRUCTION_BYTES`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instructions: String,
}

impl AgentProfile {
    /// The versioned display form, e.g. `security-reviewer@3`.
    #[must_use]
    pub fn qualified_name(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

/// Lifecycle of an agent instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentStatus {
    /// Recorded but not yet admitted by the scheduler.
    Created,
    /// Admitted; resources reserved.
    Admitted,
    /// Starting up.
    Starting,
    /// Actively reasoning or acting.
    Running,
    /// Awaiting an external result.
    Waiting,
    /// Cannot progress.
    Blocked,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
    /// The runtime can no longer confirm the worker's state after a crash or
    /// remote failure. Distinct from `Failed`: nothing is known, so nothing may
    /// be assumed.
    Lost,
}

impl AgentStatus {
    /// Whether the agent has reached a state it will not leave on its own.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        // `LOST` is terminal: nothing moves a lost agent again, and a restart
        // is a new instance.
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Lost
        )
    }
}

/// Where an agent sits in its tree.
///
/// Lineage drives capability attenuation, budget inheritance, cancellation,
/// provenance, context policy, and audit. No child may claim unrelated lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentLineage {
    /// The root of this agent's tree.
    pub root_agent_id: AgentId,
    /// The immediate parent. `None` only for the root itself.
    pub parent_agent_id: Option<AgentId>,
    /// Distance from the root. Zero for the root (defaults the maximum to one).
    pub depth: u32,
}

impl AgentLineage {
    /// Lineage for a root agent.
    #[must_use]
    pub const fn root(agent_id: AgentId) -> Self {
        Self {
            root_agent_id: agent_id,
            parent_agent_id: None,
            depth: 0,
        }
    }

    /// Lineage for a direct child of `self`.
    #[must_use]
    pub const fn child_of(&self, parent_agent_id: AgentId) -> Self {
        Self {
            root_agent_id: self.root_agent_id,
            parent_agent_id: Some(parent_agent_id),
            depth: self.depth + 1,
        }
    }

    /// Whether this is a root agent.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.parent_agent_id.is_none()
    }
}

/// One concrete reasoning worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentInstance {
    /// Stable identity.
    pub id: AgentId,
    /// The profile version this instance was created from.
    pub profile_id: AgentProfileId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The session it belongs to.
    pub session_id: SessionId,
    /// The task it is responsible for.
    pub task_id: TaskId,
    /// Where it sits in its tree.
    pub lineage: AgentLineage,
    /// Lifecycle state.
    pub status: AgentStatus,
    /// Its resource allocation.
    pub budget_id: Option<BudgetId>,
    /// The workspace view it operates against.
    pub workspace_id: Option<WorkspaceId>,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it finished, if it has.
    pub completed_at: Option<Timestamp>,
    /// The lost instance this one restarts. Unique: a lost instance has at most
    /// one restart. Absent on every instance that restarts nothing, and on
    /// every one written before restarts were recorded.
    #[serde(default)]
    pub restart_of: Option<AgentId>,
}

/// How a child agent ended, as its result records it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentResultStatus {
    /// Its task completed through a validated status change.
    Completed,
    /// Its loop ended any other way.
    Failed,
    /// It was cancelled.
    Cancelled,
    /// Its host died while its turn was in flight.
    Lost,
}

impl AgentResultStatus {
    /// Every status, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Completed, Self::Failed, Self::Cancelled, Self::Lost]
    }

    /// The instance status an agent ends with.
    #[must_use]
    pub const fn agent_status(self) -> AgentStatus {
        match self {
            Self::Completed => AgentStatus::Completed,
            Self::Failed => AgentStatus::Failed,
            Self::Cancelled => AgentStatus::Cancelled,
            Self::Lost => AgentStatus::Lost,
        }
    }
}

/// The standing of a finding's claim. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EpistemicType {
    /// Seen directly, in evidence it cites.
    Observation,
    /// Reasoned from evidence.
    Inference,
    /// Proposed, not yet supported.
    Hypothesis,
}

impl EpistemicType {
    /// Every type, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Observation, Self::Inference, Self::Hypothesis]
    }
}

/// One claim in an agent result: a claim with its standing, never truth on its
/// own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Finding {
    /// Stable identity.
    pub id: FindingId,
    /// What it claims.
    pub claim: String,
    /// Its standing.
    pub epistemic_type: EpistemicType,
    /// How much it matters, in the child's words, where it said.
    pub severity: Option<String>,
    /// What it cites: events and artifacts that resolved in the session's
    /// ledger.
    pub evidence_refs: Vec<EvidenceRef>,
    /// How many cited references did not resolve, and were dropped.
    pub unresolved_evidence: u32,
    /// What it applies to, where it said.
    pub scope: Option<String>,
}

/// What a child spent, by budget dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentUsage {
    /// Model invocations.
    pub model_calls: u64,
    /// Tool calls.
    pub tool_calls: u64,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Reported cost, in micro-units.
    pub cost_micros: u64,
    /// Wall time, in milliseconds.
    pub wall_time_ms: u64,
}

/// What a child agent hands back.
///
/// The child's model supplies `summary`, `findings` and `unresolved`; the host
/// composes the rest from its own records, and stores the whole value as
/// `artifact_id`, task-specific `details` included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentResult {
    /// Stable identity.
    pub id: AgentResultId,
    /// The child, for a child's result; absent for any other's.
    pub agent_id: Option<AgentId>,
    /// The remote task, for a remote agent's result; absent for any other's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_task_id: Option<crate::ids::RemoteTaskId>,
    /// The program's task, for a program agent's result; absent for any
    /// other's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<crate::ids::ProgramTaskId>,
    /// The evidence authority its findings carry: a child's inference, or
    /// the assertion of a remote agent or a program agent, never more
    /// whatever the findings call themselves. Read as a child's from a result stored before results
    /// carried an authority, which only a child's could be.
    #[serde(default = "child_authority")]
    pub authority: crate::authority::EvidenceAuthority,
    /// Its task.
    pub task_id: TaskId,
    /// How it ended.
    pub status: AgentResultStatus,
    /// What it reports, in its words, or the host's when it gave none.
    pub summary: String,
    /// Its claims.
    pub findings: Vec<Finding>,
    /// Everything its findings cite.
    pub evidence: Vec<EvidenceRef>,
    /// The artifacts it stored.
    pub artifacts: Vec<ArtifactId>,
    /// The change set an implementer's overlay, or a program agent's, was
    /// finalized into when its task completed, if it changed anything.
    pub changesets: Vec<ChangeSetId>,
    /// What it left open.
    pub unresolved: Vec<String>,
    /// The memory proposals it made.
    pub memory_proposals: Vec<MemoryProposalId>,
    /// What it spent.
    pub usage: AgentUsage,
    /// The whole result, stored.
    pub artifact_id: ArtifactId,
    /// When it was recorded.
    pub created_at: crate::time::Timestamp,
}

const fn child_authority() -> crate::authority::EvidenceAuthority {
    crate::authority::EvidenceAuthority::SubagentInference
}

impl AgentResult {
    /// The authority a result of a child carries.
    pub const CHILD_AUTHORITY: crate::authority::EvidenceAuthority = child_authority();

    /// The authority a result of a remote task, or of a program's, carries.
    pub const REMOTE_AUTHORITY: crate::authority::EvidenceAuthority =
        crate::authority::EvidenceAuthority::ExternalAgentAssertion;

    /// Refuse a result that names more than one of a child, a remote task and
    /// a program's task, or none, or carries an authority other than its
    /// source's.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let authority = match (self.agent_id, self.remote_task_id, self.program_task_id) {
            (Some(_), None, None) => Self::CHILD_AUTHORITY,
            (None, Some(_), None) | (None, None, Some(_)) => Self::REMOTE_AUTHORITY,
            _ => {
                return Err(crate::error::DomainError::Malformed {
                    field: "agent_result.agent_id",
                    reason: "a result is a child's, a remote task's or a program's, exactly one",
                });
            }
        };
        if self.authority != authority {
            return Err(crate::error::DomainError::Malformed {
                field: "agent_result.authority",
                reason: "a child's result is its inference, and any other's an assertion",
            });
        }
        Ok(())
    }
}

/// What an agent message is for. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageType {
    /// Asks something. A child's question wakes a parent waiting on its join,
    /// and the child may wait for the answer.
    Question,
    /// Answers a question, named by `in_reply_to`.
    Answer,
    /// Asks for evidence.
    EvidenceRequest,
    /// Gives evidence asked for.
    EvidenceResponse,
    /// Says how work is going.
    Status,
    /// Says the sender cannot go on. A child's wakes a parent waiting on its
    /// join.
    Blocked,
    /// Coordinates work between parent and child.
    Coordination,
}

/// How soon a message should be read. Closed.
///
/// `Ord` places the most urgent greatest, the order a recipient's unread
/// messages are compiled in.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessagePriority {
    /// Read when there is room.
    Low,
    /// The default.
    #[default]
    Normal,
    /// Read first.
    High,
}

/// What a message points at, each in the session's ledger. Closed kinds:
/// `EVENT`, `ARTIFACT`, `CHANGESET`, `RESULT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", content = "id", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageReference {
    /// A recorded event.
    Event(EventId),
    /// A stored artifact.
    Artifact(ArtifactId),
    /// A change set.
    Changeset(ChangeSetId),
    /// A child's result.
    Result(AgentResultId),
}

/// Structured communication between a parent and one of its own children,
/// either way round, or between a remote task or a program's and the agent that
/// delegated it.
///
/// Its words are its sender's and never instruct; it is not placed in its
/// recipient's context until compiled there, at most ten at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentMessage {
    /// Stable identity.
    pub id: AgentMessageId,
    /// The sender; absent for a message from a remote task or a program's.
    pub from_agent_id: Option<AgentId>,
    /// The recipient; absent for a message to a remote task or a program's.
    pub to_agent_id: Option<AgentId>,
    /// The remote task at the other end, for a message between a remote
    /// task and the agent that delegated it, in place of a child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_task_id: Option<crate::ids::RemoteTaskId>,
    /// The program's task at the other end, in the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<crate::ids::ProgramTaskId>,
    /// The sender's task.
    pub task_id: TaskId,
    /// What it is for.
    pub r#type: MessageType,
    /// Its words, at most [`AgentMessage::MAX_BODY_BYTES`], past the secret
    /// gate before anything recorded them.
    pub body: String,
    /// What it points at.
    pub references: Vec<MessageReference>,
    /// The question an answer answers.
    pub in_reply_to: Option<AgentMessageId>,
    /// How soon to read it.
    pub priority: MessagePriority,
    /// When it first entered a context sent to its recipient's model.
    pub read_at: Option<Timestamp>,
    /// When it was sent.
    pub created_at: Timestamp,
}

impl AgentMessage {
    /// The largest body, in bytes (provisional: a message, not a document;
    /// half the 8 KiB inline bound, so the event that carries it inline always
    /// fits that bound).
    pub const MAX_BODY_BYTES: usize = 4_000;

    /// The most references one message carries (provisional: a message
    /// points at a few things; sixteen references and the largest body still
    /// fit within the inline bound of the event that carries them, and each is
    /// checked against the session's ledger before it is sent).
    pub const MAX_REFERENCES: usize = 16;

    /// Refuse a message that is empty, too long, sent to its own sender, or an
    /// answer that names no question.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if self.body.trim().is_empty() {
            return malformed("agent_message.body", "a message has words");
        }
        if self.body.len() > Self::MAX_BODY_BYTES {
            return malformed(
                "agent_message.body",
                "a message body is at most 4,000 bytes",
            );
        }
        if self.references.len() > Self::MAX_REFERENCES {
            return malformed(
                "agent_message.references",
                "a message carries at most 16 references",
            );
        }
        let outside = usize::from(self.remote_task_id.is_some())
            + usize::from(self.program_task_id.is_some());
        match (self.from_agent_id, self.to_agent_id, outside) {
            (Some(from), Some(to), 0) if from == to => {
                return malformed("agent_message", "an agent does not message itself");
            }
            (Some(_), Some(_), 0) | (Some(_), None, 1) | (None, Some(_), 1) => {}
            _ => {
                return malformed(
                    "agent_message.remote_task_id",
                    "a message is between two agents, or between an agent and one remote task or \
                     program's task",
                );
            }
        }
        if (self.r#type == MessageType::Answer) != self.in_reply_to.is_some() {
            return malformed(
                "agent_message.in_reply_to",
                "an answer names the question it answers, and only an answer does",
            );
        }
        if self.in_reply_to == Some(self.id) {
            return malformed(
                "agent_message.in_reply_to",
                "a message does not answer itself",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(r#type: MessageType) -> AgentMessage {
        AgentMessage {
            id: AgentMessageId::generate(),
            from_agent_id: Some(AgentId::generate()),
            to_agent_id: Some(AgentId::generate()),
            remote_task_id: None,
            program_task_id: None,
            task_id: TaskId::generate(),
            r#type,
            body: "which test fixture covers the parser?".into(),
            references: vec![MessageReference::Artifact(ArtifactId::generate())],
            in_reply_to: None,
            priority: MessagePriority::default(),
            read_at: None,
            created_at: Timestamp::from_unix_nanos(0).unwrap(),
        }
    }

    #[test]
    fn a_message_body_is_bounded_so_its_event_carries_it_inline() {
        // The body is carried inline in `agent.message.sent`, so a longer one
        // would push the event past its inline bound or into an artifact a
        // client cannot read.
        let mut question = message(MessageType::Question);
        question.body = "x".repeat(AgentMessage::MAX_BODY_BYTES);
        assert!(question.validate().is_ok());
        question.body.push('x');
        assert!(question.validate().is_err());
        question.body = "  ".into();
        assert!(question.validate().is_err());
    }

    #[test]
    fn an_answer_names_its_question_and_nothing_else_names_one() {
        // `in_reply_to?` is the question an answer answers, which is what
        // resumes a child waiting on it.
        let mut answer = message(MessageType::Answer);
        assert!(answer.validate().is_err());
        answer.in_reply_to = Some(AgentMessageId::generate());
        assert!(answer.validate().is_ok());
        answer.in_reply_to = Some(answer.id);
        assert!(answer.validate().is_err());
        let mut status = message(MessageType::Status);
        status.in_reply_to = Some(AgentMessageId::generate());
        assert!(status.validate().is_err());
    }

    #[test]
    fn an_agent_does_not_message_itself() {
        let mut question = message(MessageType::Question);
        question.to_agent_id = question.from_agent_id;
        assert!(question.validate().is_err());
    }

    // A remote task stands in for one end, the delegating agent is the other,
    // and nothing else is a message.
    #[test]
    fn a_message_with_a_remote_task_has_an_agent_at_its_other_end() {
        let mut from_remote = message(MessageType::Question);
        from_remote.from_agent_id = None;
        assert!(from_remote.validate().is_err(), "no sender at all");
        from_remote.remote_task_id = Some(crate::ids::RemoteTaskId::generate());
        assert!(from_remote.validate().is_ok());
        from_remote.to_agent_id = None;
        assert!(
            from_remote.validate().is_err(),
            "a remote task at both ends"
        );
        let mut both = message(MessageType::Status);
        both.remote_task_id = Some(crate::ids::RemoteTaskId::generate());
        assert!(both.validate().is_err(), "two agents and a remote task");
    }

    #[test]
    fn a_message_reference_is_a_kind_and_an_identity_on_the_wire() {
        let changeset = ChangeSetId::generate();
        let value = serde_json::to_value(MessageReference::Changeset(changeset)).unwrap();
        assert_eq!(value["kind"], "CHANGESET");
        assert_eq!(value["id"], changeset.to_string());
        assert!(MessagePriority::High > MessagePriority::Normal);
        assert!(MessagePriority::Normal > MessagePriority::Low);
    }

    #[test]
    fn lineage_depth_increases_downward_only() {
        let root_id = AgentId::generate();
        let root = AgentLineage::root(root_id);
        assert!(root.is_root());
        assert_eq!(root.depth, 0);

        let child = root.child_of(root_id);
        assert!(!child.is_root());
        assert_eq!(child.depth, 1);
        assert_eq!(child.root_agent_id, root_id, "a child keeps its root");

        let grandchild_parent = AgentId::generate();
        let grandchild = child.child_of(grandchild_parent);
        assert_eq!(grandchild.depth, 2);
        assert_eq!(grandchild.root_agent_id, root_id);
        assert_eq!(grandchild.parent_agent_id, Some(grandchild_parent));
    }

    #[test]
    fn an_empty_ceiling_permits_nothing() {
        let ceiling = CapabilityCeiling::default();
        assert!(ceiling.allowed.is_empty());
        assert!(!ceiling.delegation.allowed);
    }

    #[test]
    fn profiles_are_versioned_by_name() {
        let profile = AgentProfile {
            id: AgentProfileId::generate(),
            name: "security-reviewer".into(),
            version: 3,
            role: "Reviews authentication changes".into(),
            epistemic_role: EpistemicRole::Reviewer,
            inference_requirements: InferenceRequirements::default(),
            capability_ceiling: CapabilityCeiling::default(),
            status: ProfileStatus::Active,
            created_at: Timestamp::UNIX_EPOCH,
            instruction_refs: Vec::new(),
        };
        assert_eq!(profile.qualified_name(), "security-reviewer@3");

        let json = serde_json::to_string(&profile).unwrap();
        assert!(
            !json.contains("gpt") && !json.contains("claude"),
            "a profile must not carry a model name"
        );
    }
}
