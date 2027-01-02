//! Client-facing read models.
//!
//! These are **not** the domain types. The design forbids reusing protocol DTOs as
//! the internal domain model, and the same separation in reverse is what lets the
//! wire format stay stable while the domain evolves.
//!
//! Each type here is a projection: it drops fields a client has no business
//! seeing, flattens ones a client should not have to join, and never carries
//! bulk content (— that arrives by artifact id).

use serde::{Deserialize, Serialize};

use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalRisk, IntegrationItem, PolicyEffect, PolicyLayer,
    ResourceScope,
};
use oath_core::ids::{
    AgentId, AgentResultId, ApprovalRequestId, ArtifactId, ChangeSetId, GrantId,
    MemoryScopeQuestionId, PolicyRuleId, PrincipalId, SessionId, TaskId, TurnId,
};
use oath_core::session::Session;
use oath_core::task::{Task, TaskState as DomainTaskState};
use oath_core::time::Timestamp;

use crate::cursor::EventCursor;

/// A session's lifecycle, as the wire describes it.
///
/// This list is the whole of what a client may be told a session is doing. It
/// widens only by a versioned protocol change.
// Everything below this line stays out of the generated schema, which is a
// public contract and no place for a note about this crate's internals.
//
// A deliberate copy of `oath_core::session::SessionStatus` rather than a
// re-export. A status vocabulary is not an identity value type; it is exactly
// the semantics this projection exists to insulate. Sharing the domain enum
// would put every future domain-internal state — a scheduler admission state,
// say — onto a versioned public contract the moment it was added, and the schema
// drift check would pass, because the regenerated file would be "current".
//
// The `From` impl below matches exhaustively, so adding a domain variant is a
// compile error here and someone has to decide whether clients should see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionState {
    /// Recorded but not yet started.
    Created,
    /// Currently able to make progress.
    Active,
    /// Deliberately halted; resumable.
    Paused,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
    /// Retained for history, not resumable without explicit revival.
    Archived,
}

impl From<oath_core::session::SessionStatus> for SessionState {
    fn from(status: oath_core::session::SessionStatus) -> Self {
        use oath_core::session::SessionStatus as S;
        match status {
            S::Created => Self::Created,
            S::Active => Self::Active,
            S::Paused => Self::Paused,
            S::Completed => Self::Completed,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
            S::Archived => Self::Archived,
        }
    }
}

/// A task's lifecycle, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`].
// The rustdoc above is copied verbatim into the generated JSON Schema, which is
// a versioned public contract, so it says what the value *means* to a client and
// nothing about how this crate is put together. For the record kept where it
// belongs: the domain type this copies is `oath_core::task::TaskStatus`, which
// lives on `TaskState` rather than on `Task`, and the name collision with the
// domain's own `TaskState` is why that import is aliased above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskState {
    /// Recorded but not yet queued.
    Created,
    /// Awaiting admission.
    Queued,
    /// Assigned to an agent but not yet running.
    Assigned,
    /// Actively progressing.
    Running,
    /// Awaiting an external result.
    Waiting,
    /// Cannot progress until a blocker clears.
    Blocked,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
}

impl From<oath_core::task::TaskStatus> for TaskState {
    fn from(status: oath_core::task::TaskStatus) -> Self {
        use oath_core::task::TaskStatus as S;
        match status {
            S::Created => Self::Created,
            S::Queued => Self::Queued,
            S::Assigned => Self::Assigned,
            S::Running => Self::Running,
            S::Waiting => Self::Waiting,
            S::Blocked => Self::Blocked,
            S::Completed => Self::Completed,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
        }
    }
}

/// An agent's lifecycle, as the wire describes it.
///
/// This list is the whole of what a client may be told an agent is doing. It
/// widens only by a versioned protocol change.
// A deliberate copy, for the reason given on `SessionState`: the `From` impl
// below is exhaustive, so a domain variant added later is a compile error here
// rather than a new public contract value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentState {
    /// Recorded but not yet admitted.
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
    /// The host can no longer confirm what it is doing. Not the same as failed:
    /// nothing is known, so nothing may be assumed.
    Lost,
}

impl From<oath_core::agent::AgentStatus> for AgentState {
    fn from(status: oath_core::agent::AgentStatus) -> Self {
        use oath_core::agent::AgentStatus as S;
        match status {
            S::Created => Self::Created,
            S::Admitted => Self::Admitted,
            S::Starting => Self::Starting,
            S::Running => Self::Running,
            S::Waiting => Self::Waiting,
            S::Blocked => Self::Blocked,
            S::Completed => Self::Completed,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
            S::Lost => Self::Lost,
        }
    }
}

/// Whether a host's agents can be answered with nobody signing in first. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignedIn {
    /// By a credential that is there and nobody refused.
    Yes,
    /// Not before somebody signs in or gives a key: each is absent, or was refused.
    No,
    /// By a model that asks for none.
    NotNeeded,
    /// Not before a model is set up: none may answer an agent.
    NothingSet,
    /// The host could not read whether a credential is there.
    Unknown,
}

/// What a credential is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CredentialSort {
    /// A key.
    ApiKey,
    /// A plan of an account a person signed in to.
    Plan,
    /// An identity something else vouches for.
    Identity,
}

/// Whether a credential may be used. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CredentialStanding {
    /// It is there, and nobody has refused it.
    Usable,
    /// There is none.
    Absent,
    /// Its provider refused it, and there has been no other since.
    Refused,
    /// The host could not read whether there is one.
    Unread,
}

/// A credential that a host's agents are answered by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CredentialSummary {
    /// What its person called it.
    pub name: String,
    /// What it is.
    pub sort: CredentialSort,
    /// Whether it may be used.
    pub standing: CredentialStanding,
    /// The deployments it is for.
    pub deployments: Vec<String>,
}

/// What an agent says of its work as it does it, each a line of its own words.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgressSummary {
    /// What is done. Absent when nothing, as each of these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed: Vec<String>,
    /// What it is at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub current: Vec<String>,
    /// What cannot go on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// What is not settled yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
}

impl ProgressSummary {
    /// What `state` says of its task's work.
    #[must_use]
    pub fn from_domain(state: &oath_core::task::TaskState) -> Self {
        Self {
            completed: state.completed.clone(),
            current: state.current.clone(),
            blocked: state.blocked.clone(),
            unresolved: state.unresolved.clone(),
        }
    }
}

/// What a worker was given to do, as it was given it: a child agent, or an agent program.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AssignmentSummary {
    /// What it is for.
    pub objective: String,
    /// What it must deliver, where that was said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deliverable: Option<String>,
    /// What counts as done. Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub success_criteria: Vec<String>,
    /// The terms it is bound by. Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<String>,
    /// The paths it was pointed at. Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

impl AssignmentSummary {
    /// What `task`'s contract gives its worker.
    #[must_use]
    pub fn from_domain(task: &oath_core::task::Task) -> Self {
        Self {
            objective: task.objective.clone(),
            deliverable: task.deliverable.clone(),
            success_criteria: task.success_criteria.clone(),
            constraints: task.constraint_words(),
            files: task.context_spec.files.clone(),
        }
    }
}

/// An agent as a client sees it.
///
/// Both list the session's agents among what a snapshot carries. What a client
/// needs is which agents exist, what each is doing and for what, how they are related,
/// and where the files it shows of one are; the grant, the budget and the rest of the
/// workspace are host concerns and are not here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSummary {
    /// Stable identity.
    pub agent_id: AgentId,
    /// The task it is working.
    pub task_id: TaskId,
    /// What it is doing.
    pub status: AgentState,
    /// Its parent, absent for the root agent.
    pub parent_agent_id: Option<AgentId>,
    /// Distance from the root. Zero for the root itself.
    pub depth: u32,
    /// The name of the profile it was made from. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// What its task is for, its first words. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<String>,
    /// The folder it works in, where that is a copy of its own and not the session's. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl AgentSummary {
    /// Project a domain agent for a client.
    #[must_use]
    pub fn from_domain(agent: &oath_core::agent::AgentInstance) -> Self {
        Self {
            agent_id: agent.id,
            task_id: agent.task_id,
            status: agent.status.into(),
            parent_agent_id: agent.lineage.parent_agent_id,
            depth: agent.lineage.depth,
            profile: None,
            objective: None,
            folder: None,
        }
    }

    /// The same, with the profile it was made from, the first words of what its task is for and the folder
    /// of its own, as the caller read them.
    #[must_use]
    pub fn given(
        self,
        profile: Option<String>,
        objective: Option<String>,
        folder: Option<String>,
    ) -> Self {
        Self {
            profile,
            objective,
            folder,
            ..self
        }
    }
}

/// How a child agent ended, as its result records it (converted status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentResultState {
    /// Its task completed.
    Completed,
    /// It ended without completing its task.
    Failed,
    /// It was cancelled.
    Cancelled,
    /// Its host stopped while it was working.
    Lost,
}

impl From<oath_core::agent::AgentResultStatus> for AgentResultState {
    fn from(status: oath_core::agent::AgentResultStatus) -> Self {
        use oath_core::agent::AgentResultStatus as S;
        match status {
            S::Completed => Self::Completed,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
            S::Lost => Self::Lost,
        }
    }
}

/// What a finding claims to be (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingKind {
    /// Seen directly.
    Observation,
    /// Reasoned from what was seen.
    Inference,
    /// A guess not yet tested.
    Hypothesis,
}

impl From<oath_core::agent::EpistemicType> for FindingKind {
    fn from(kind: oath_core::agent::EpistemicType) -> Self {
        use oath_core::agent::EpistemicType as E;
        match kind {
            E::Observation => Self::Observation,
            E::Inference => Self::Inference,
            E::Hypothesis => Self::Hypothesis,
        }
    }
}

/// What an agent message is for (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageKind {
    /// It asks something.
    Question,
    /// It answers a question.
    Answer,
    /// It asks for evidence.
    EvidenceRequest,
    /// It gives evidence asked for.
    EvidenceResponse,
    /// It says how work is going.
    Status,
    /// Its sender cannot go on.
    Blocked,
    /// It coordinates work.
    Coordination,
}

impl From<oath_core::agent::MessageType> for MessageKind {
    fn from(kind: oath_core::agent::MessageType) -> Self {
        use oath_core::agent::MessageType as M;
        match kind {
            M::Question => Self::Question,
            M::Answer => Self::Answer,
            M::EvidenceRequest => Self::EvidenceRequest,
            M::EvidenceResponse => Self::EvidenceResponse,
            M::Status => Self::Status,
            M::Blocked => Self::Blocked,
            M::Coordination => Self::Coordination,
        }
    }
}

/// How soon a message should be read (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageUrgency {
    /// When there is room.
    Low,
    /// The default.
    Normal,
    /// First.
    High,
}

impl From<oath_core::agent::MessagePriority> for MessageUrgency {
    fn from(priority: oath_core::agent::MessagePriority) -> Self {
        use oath_core::agent::MessagePriority as P;
        match priority {
            P::Low => Self::Low,
            P::Normal => Self::Normal,
            P::High => Self::High,
        }
    }
}

/// What a message points at, as the wire spells its kind (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageReferenceKind {
    /// A recorded event.
    Event,
    /// A stored artifact.
    Artifact,
    /// A change set.
    Changeset,
    /// A child's result.
    Result,
}

/// One reference of a message, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MessageReferenceSummary {
    /// What it points at.
    pub kind: MessageReferenceKind,
    /// Its identity.
    pub id: String,
}

impl From<&oath_core::agent::MessageReference> for MessageReferenceSummary {
    fn from(reference: &oath_core::agent::MessageReference) -> Self {
        use oath_core::agent::MessageReference as R;
        let (kind, id) = match reference {
            R::Event(id) => (MessageReferenceKind::Event, id.to_string()),
            R::Artifact(id) => (MessageReferenceKind::Artifact, id.to_string()),
            R::Changeset(id) => (MessageReferenceKind::Changeset, id.to_string()),
            R::Result(id) => (MessageReferenceKind::Result, id.to_string()),
        };
        Self { kind, id }
    }
}

/// Where a change set is (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangesetState {
    /// Made, and not yet passed by a verifier.
    Created,
    /// A verifier passed it.
    Reviewed,
    /// Being written into its target.
    Publishing,
    /// Written.
    Published,
    /// Its target moved under it.
    Conflicted,
    /// Declined.
    Rejected,
}

impl From<oath_core::workspace::ChangeSetStatus> for ChangesetState {
    fn from(status: oath_core::workspace::ChangeSetStatus) -> Self {
        use oath_core::workspace::ChangeSetStatus as S;
        match status {
            S::Created => Self::Created,
            S::Reviewed => Self::Reviewed,
            S::Publishing => Self::Publishing,
            S::Published => Self::Published,
            S::Conflicted => Self::Conflicted,
            S::Rejected => Self::Rejected,
        }
    }
}

/// What a change set does to one file (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileChangeState {
    /// It adds the file.
    Added,
    /// It changes the file.
    Modified,
    /// It deletes the file.
    Deleted,
}

impl From<oath_core::workspace::FileChangeKind> for FileChangeState {
    fn from(kind: oath_core::workspace::FileChangeKind) -> Self {
        use oath_core::workspace::FileChangeKind as K;
        match kind {
            K::Added => Self::Added,
            K::Modified => Self::Modified,
            K::Deleted => Self::Deleted,
        }
    }
}

/// What one of a verifier's checks found (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckResult {
    /// It showed what was required.
    Passed,
    /// It showed otherwise.
    Failed,
    /// It could not be run or read.
    NotRun,
}

impl From<oath_core::workspace::CheckOutcome> for CheckResult {
    fn from(outcome: oath_core::workspace::CheckOutcome) -> Self {
        use oath_core::workspace::CheckOutcome as C;
        match outcome {
            C::Passed => Self::Passed,
            C::Failed => Self::Failed,
            C::NotRun => Self::NotRun,
        }
    }
}

/// One file of a change set, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FileChangeSummary {
    /// The workspace path.
    pub path: String,
    /// What the change set does to it.
    pub change: FileChangeState,
    /// Its new content's size in bytes; absent for a deletion.
    pub size: Option<u64>,
}

/// One check a verifier made, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CheckSummary {
    /// What was run or read.
    pub subject: String,
    /// What it found.
    pub check: CheckResult,
    /// What it showed, briefly.
    pub detail: Option<String>,
    /// The run the host bound it to: a `PASSED` check whose subject names a
    /// command the verifier ran in its view, which exited 0. Additive: absent
    /// for every other check, and for every verdict recorded before evidence
    /// was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CheckEvidence>,
}

/// The run a verifier's check was bound to, as a client is shown it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CheckEvidence {
    /// The operation that ran the command.
    pub operation_id: oath_core::ids::OperationId,
    /// How it exited.
    pub exit_code: i32,
}

/// One verifier's verdict on a change set, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VerdictSummary {
    /// The verifier child, or, for an agent program's verdict, the agent that
    /// gave it the task.
    pub verifier_agent_id: AgentId,
    /// The program's task that gave it, where a program did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<oath_core::ids::ProgramTaskId>,
    /// Its result, which `agent.inspect` shows whole.
    pub result_id: AgentResultId,
    /// What it found.
    pub verification: Verification,
    /// The workspace revision it verified against.
    pub target_revision: String,
    /// Its checks.
    pub checks: Vec<CheckSummary>,
}

/// An operation whose outcome is `UNKNOWN`, as the snapshot lists it for a
/// person to settle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnknownOperationSummary {
    /// The operation.
    pub operation_id: oath_core::ids::OperationId,
    /// What kind of effect it is.
    pub kind: String,
    /// The tool its call named, if a call asked for it.
    pub tool: Option<String>,
    /// What it acted on, as its call named it.
    pub target: Option<String>,
    /// When it started.
    pub started_at: Option<oath_core::time::Timestamp>,
    /// Why its outcome is unknown, in the host's words.
    pub reason: Option<String>,
}

/// A change set waiting on a person or a verifier, as the snapshot lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PendingChangeset {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// Where it is.
    pub status: ChangesetState,
    /// The child that made it, or, for an agent program's, the agent that gave
    /// it the task.
    pub made_by: AgentId,
    /// The program's task it was made for, where a program made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<oath_core::ids::ProgramTaskId>,
    /// Whether its latest verdict is a pass.
    pub verified: bool,
}

/// A verifier's verdict on a change set (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verification {
    /// It passed.
    Pass,
    /// It failed.
    Fail,
}

impl From<oath_core::workspace::Verdict> for Verification {
    fn from(verdict: oath_core::workspace::Verdict) -> Self {
        match verdict {
            oath_core::workspace::Verdict::Pass => Self::Pass,
            oath_core::workspace::Verdict::Fail => Self::Fail,
        }
    }
}

/// One finding of a child's result, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FindingSummary {
    /// What it claims.
    pub claim: String,
    /// What standing it claims.
    pub kind: FindingKind,
    /// How many of its citations resolved.
    pub evidence: u32,
    /// How many did not.
    pub unresolved_evidence: u32,
}

/// A child agent's result, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentResultSummary {
    /// The result.
    pub result_id: oath_core::ids::AgentResultId,
    /// The child.
    pub agent_id: AgentId,
    /// Its task.
    pub task_id: TaskId,
    /// How it ended.
    pub status: AgentResultState,
    /// What it said.
    pub summary: String,
    /// What it found.
    pub findings: Vec<FindingSummary>,
    /// What it left open.
    pub unresolved: Vec<String>,
    /// The whole result.
    pub artifact_id: oath_core::ids::ArtifactId,
    /// When it was recorded.
    pub created_at: Timestamp,
}

impl AgentResultSummary {
    /// Project a child's result for a client; `None` for a remote task's,
    /// which names no agent.
    #[must_use]
    pub fn from_domain(result: &oath_core::agent::AgentResult) -> Option<Self> {
        Some(Self {
            result_id: result.id,
            agent_id: result.agent_id?,
            task_id: result.task_id,
            status: result.status.into(),
            summary: result.summary.clone(),
            findings: result
                .findings
                .iter()
                .map(|finding| FindingSummary {
                    claim: finding.claim.clone(),
                    kind: finding.epistemic_type.into(),
                    evidence: u32::try_from(finding.evidence_refs.len()).unwrap_or(u32::MAX),
                    unresolved_evidence: finding.unresolved_evidence,
                })
                .collect(),
            unresolved: result.unresolved.clone(),
            artifact_id: result.artifact_id,
            created_at: result.created_at,
        })
    }
}

/// An agent's budget, as a client is shown it: each bound that is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BudgetSummary {
    /// Model calls.
    pub max_calls: Option<u64>,
    /// Tool calls.
    pub max_tool_calls: Option<u64>,
    /// Input tokens.
    pub max_input_tokens: Option<u64>,
    /// Output tokens.
    pub max_output_tokens: Option<u64>,
    /// Cost, in micro-units.
    pub max_cost_micros: Option<u64>,
    /// Wall time, in milliseconds.
    pub max_wall_time_ms: Option<u64>,
    /// Children it may have.
    pub max_children: Option<u32>,
    /// Children it may have running at once.
    pub max_concurrency: Option<u32>,
}

impl BudgetSummary {
    /// Project a domain budget's limits for a client.
    #[must_use]
    pub const fn from_domain(limits: &oath_core::budget::ResourceLimits) -> Self {
        Self {
            max_calls: limits.max_calls,
            max_tool_calls: limits.max_tool_calls,
            max_input_tokens: limits.max_input_tokens,
            max_output_tokens: limits.max_output_tokens,
            max_cost_micros: limits.max_cost_micros,
            max_wall_time_ms: limits.max_wall_time_ms,
            max_children: limits.max_children,
            max_concurrency: limits.max_concurrency,
        }
    }
}

/// What an agent has spent, counted from the ledger.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct SpendSummary {
    /// Model calls.
    pub model_calls: u64,
    /// Tool calls.
    pub tool_calls: u64,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cost, in micro-units.
    pub cost_micros: u64,
}

// ── Tasks given to agent programs ──────────────────────────────────────────

/// What an agent program was asked to be (converted role).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramRoleName {
    /// It reads and reports.
    Explorer,
    /// It changes files in a view of its own.
    Implementer,
    /// It checks a change set and gives a verdict.
    Verifier,
}

impl From<oath_core::agent::EpistemicRole> for ProgramRoleName {
    fn from(role: oath_core::agent::EpistemicRole) -> Self {
        use oath_core::agent::EpistemicRole as R;
        // A program is none of the others: its record refuses them.
        match role {
            R::Implementer => Self::Implementer,
            R::Verifier => Self::Verifier,
            // Non-exhaustive, so a wildcard is mandatory.
            _ => Self::Explorer,
        }
    }
}

/// Where a task given to an agent program is (converted from its record, whose
/// ending and pause it says in one word).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramTaskState {
    /// Recorded, and its program not begun: it waits its turn.
    Waiting,
    /// Its program is at work.
    Running,
    /// Stopped, its work and its conversation kept to be gone on with.
    Paused,
    /// Its program finished it.
    Finished,
    /// Its program gave no answer, or failed.
    Failed,
    /// Its time ran out, and it could not be paused.
    OutOfTime,
    /// It was cancelled.
    Cancelled,
    /// Its host stopped, and it could not be taken up again.
    Lost,
    /// Its program was never begun.
    NotStarted,
}

impl From<oath_core::program_agent::ProgramTaskEnding> for ProgramTaskState {
    fn from(ending: oath_core::program_agent::ProgramTaskEnding) -> Self {
        use oath_core::program_agent::ProgramTaskEnding as E;
        match ending {
            E::Finished => Self::Finished,
            E::Failed => Self::Failed,
            E::OutOfTime => Self::OutOfTime,
            E::Cancelled => Self::Cancelled,
            E::Lost => Self::Lost,
            E::NotStarted => Self::NotStarted,
        }
    }
}

/// Why a program's task is paused (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramPauseName {
    /// It waits for the answer to its question.
    Question,
    /// Its host stopped as it worked.
    HostStopped,
    /// Its plan has nothing left.
    PlanSpent,
    /// It has used its time.
    OutOfTime,
    /// It has used what its task may.
    BudgetSpent,
    /// Its session is paused.
    SessionPaused,
}

impl From<oath_core::program_agent::ProgramPauseReason> for ProgramPauseName {
    fn from(reason: oath_core::program_agent::ProgramPauseReason) -> Self {
        use oath_core::program_agent::ProgramPauseReason as R;
        match reason {
            R::Question => Self::Question,
            R::HostStopped => Self::HostStopped,
            R::PlanSpent => Self::PlanSpent,
            R::OutOfTime => Self::OutOfTime,
            R::BudgetSpent => Self::BudgetSpent,
            R::SessionPaused => Self::SessionPaused,
        }
    }
}

/// How a paused program's task goes on, once someone said that it does
/// (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramGoesOnName {
    /// It is being taken up.
    Now,
    /// By itself, when what it waits for returns.
    WhenItReturns,
}

impl From<oath_core::program_agent::ProgramGoesOn> for ProgramGoesOnName {
    fn from(goes_on: oath_core::program_agent::ProgramGoesOn) -> Self {
        use oath_core::program_agent::ProgramGoesOn as G;
        match goes_on {
            G::Now => Self::Now,
            G::WhenItReturns => Self::WhenItReturns,
        }
    }
}

/// A program's task's pause, as a client is shown it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramPauseSummary {
    /// Why.
    pub reason: ProgramPauseName,
    /// Since when.
    pub since: Timestamp,
    /// When what it waits for returns, where that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
    /// How it goes on, once someone said that it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goes_on: Option<ProgramGoesOnName>,
}

impl From<oath_core::program_agent::ProgramPause> for ProgramPauseSummary {
    fn from(pause: oath_core::program_agent::ProgramPause) -> Self {
        Self {
            reason: pause.reason.into(),
            since: pause.at,
            until: pause.until,
            goes_on: pause.goes_on.map(Into::into),
        }
    }
}

/// What kind of step a program says it took (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramStepName {
    /// It read a file.
    Read,
    /// It changed a file.
    Edit,
    /// It deleted a file.
    Delete,
    /// It moved a file.
    Move,
    /// It searched.
    Search,
    /// It had a command run.
    Execute,
    /// It thought.
    Think,
    /// It read a page.
    Fetch,
    /// Something else.
    Other,
}

impl From<oath_core::program_agent::ProgramStepKind> for ProgramStepName {
    fn from(kind: oath_core::program_agent::ProgramStepKind) -> Self {
        use oath_core::program_agent::ProgramStepKind as K;
        match kind {
            K::Read => Self::Read,
            K::Edit => Self::Edit,
            K::Delete => Self::Delete,
            K::Move => Self::Move,
            K::Search => Self::Search,
            K::Execute => Self::Execute,
            K::Think => Self::Think,
            K::Fetch => Self::Fetch,
            K::Other => Self::Other,
        }
    }
}

/// How far along an entry of a program's plan is (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramPlanState {
    /// Not begun.
    Pending,
    /// Under way.
    InProgress,
    /// Done, as the program says.
    Completed,
}

impl From<oath_core::event::ProgramPlanStatus> for ProgramPlanState {
    fn from(status: oath_core::event::ProgramPlanStatus) -> Self {
        use oath_core::event::ProgramPlanStatus as S;
        match status {
            S::Pending => Self::Pending,
            S::InProgress => Self::InProgress,
            S::Completed => Self::Completed,
        }
    }
}

/// What a program's task may use, as a client is shown it: only its time always
/// has a limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramLimitsSummary {
    /// How long it may work, in milliseconds, less what it waits for answers.
    pub wall_time_ms: u64,
    /// Tokens, read uncached and written together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    /// The share of a quota window of its plan's, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_percent: Option<u32>,
    /// Tokens it may use past its plan, once that has nothing left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past_plan_tokens: Option<u64>,
    /// What it may cost, an amount and its currency, `2.50 USD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<String>,
}

impl From<oath_core::program_agent::ProgramLimits> for ProgramLimitsSummary {
    fn from(limits: oath_core::program_agent::ProgramLimits) -> Self {
        Self {
            wall_time_ms: limits.wall_time_ms,
            tokens: limits.tokens,
            plan_percent: limits.plan_percent,
            past_plan_tokens: limits.past_plan_tokens,
            cost: limits.cost.map(|cost| cost.to_string()),
        }
    }
}

/// What a program says it used, in its own numbers: nothing this host measured
/// but the share of the plan, which it read from the program's plan before and
/// after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramUseSummary {
    /// Tokens it read uncached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    /// Tokens it read from a cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    /// Tokens it wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    /// The most of one window of its plan, in tenths of a percent, its person's
    /// own use meanwhile counted with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_permille: Option<u32>,
    /// Of its tokens, those it used once its plan had nothing left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past_plan_tokens: Option<u64>,
    /// What it says its conversation has cost so far, an amount and its
    /// currency; for one that says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<String>,
}

impl From<&oath_core::program_agent::ProgramReport> for ProgramUseSummary {
    fn from(report: &oath_core::program_agent::ProgramReport) -> Self {
        Self {
            input_tokens: report.input_tokens,
            cached_tokens: report.cached_tokens,
            output_tokens: report.output_tokens,
            plan_permille: report.plan_permille,
            past_plan_tokens: report.past_plan_tokens,
            cost: report.cost.map(|cost| cost.to_string()),
        }
    }
}

/// A question an agent program asks and that waits for an answer: the agent that
/// gave it its task answers it, or its person, by telling it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramQuestionSummary {
    /// The question.
    pub message_id: oath_core::ids::AgentMessageId,
    /// Its words, its choices with them.
    pub body: String,
    /// When it asked.
    pub asked_at: Timestamp,
}

/// A task given to an agent program, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramTaskSummary {
    /// The program's task: what `program_task.tell` and the others name.
    pub program_task_id: oath_core::ids::ProgramTaskId,
    /// The local task that carries its contract.
    pub task_id: TaskId,
    /// The program, by its configured name.
    pub program: String,
    /// The agent that gave it the task.
    pub given_by: AgentId,
    /// What it was asked to be.
    pub role: ProgramRoleName,
    /// What the task is for, its first words.
    pub objective: String,
    /// The folder it works in, where that is a copy of its own and not the session's. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// Where it is.
    pub state: ProgramTaskState,
    /// Why it is paused, where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<ProgramPauseSummary>,
    /// What it asks and waits for the answer to, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions: Vec<ProgramQuestionSummary>,
    /// The model it uses, by its own name for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The effort it uses, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The ended task it goes on from, where it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues: Option<oath_core::ids::ProgramTaskId>,
    /// The step it says it is at, for one at work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doing: Option<String>,
    /// How long it has worked, in milliseconds, up to its last stop, or for one
    /// at work, to when this was read.
    pub worked_ms: u64,
    /// What it may use.
    pub limits: ProgramLimitsSummary,
    /// What it says it has used, up to its last stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<ProgramUseSummary>,
    /// When it was given.
    pub created_at: Timestamp,
    /// When it ended, for one whose result no agent has read yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    /// What its result says, likewise: the program's assertion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// The whole of that result, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<ArtifactId>,
}

/// Who has what a person said to a session's turn as it worked (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SaidTo {
    /// The turn, which gives it to its model.
    Turn,
    /// The turn, as the answer to what it had asked its person.
    Question,
    /// Nobody: no turn of the session is at work.
    Nobody,
}

/// Where what a person told an agent program is (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramReached {
    /// It has it, as it works.
    Now,
    /// It was paused, and is taken up again with it.
    TakenUp,
    /// It has it when it next listens, or starts.
    Later,
    /// It ended before it could be told.
    Ended,
}

/// What became of `agent.cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentCancelOutcome {
    /// It ended `CANCELLED` now, with its result.
    Cancelled,
    /// It was running here and has been asked to stop; its result follows
    /// as events.
    Cancelling,
    /// It had already ended.
    AlreadyEnded,
}

/// A session as a client sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSummary {
    /// Stable identity.
    pub session_id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// Lifecycle state.
    pub status: SessionState,
    /// The session this one was forked from.
    pub forked_from: Option<SessionId>,
    /// Where in the parent's history it was forked, as a public cursor: its
    /// history holds the parent's events up to this one. Absent for a session
    /// forked from nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_at: Option<EventCursor>,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// The folder it works in, when the server says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// What it is called: what its person called it, else its agent, else how
    /// its first prompt begins. Additive, and absent where nobody has called
    /// it anything ([`Self::called`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// What it is for, its objective: the person's first prompt cut to 200
    /// characters, or what its client made it with. Additive and absent for a
    /// session with no task yet or whose records could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<String>,
    /// Why its records could not be read, for a session a listing names
    /// without stopping the rest. Additive and absent for every session whose
    /// records read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
    /// The hold its task is under, when a daemon at its start did not
    /// continue its interrupted task by itself and nothing has moved it
    /// since: why, and how long its host was down. The listing, the snapshot's
    /// session and `oath status` show it; a person's `session.resume` continues
    /// the task. Additive, and absent for every session not held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<HeldTask>,
}

/// A task a daemon held for its person, as a client is shown it: what
/// `task.continuation.held` said, nothing of the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HeldTask {
    /// The task that waits.
    pub task_id: TaskId,
    /// Its turn its host's stop or death interrupted.
    pub turn_id: TurnId,
    /// Why it was not continued.
    pub reason: ContinuationHeldReason,
    /// From the host's last sign of life to the daemon's start, in seconds;
    /// absent where none was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_seconds: Option<u64>,
    /// How many of its latest turns were interrupted in a row.
    pub in_a_row: u32,
    /// When the backup the store was restored from was taken, for a task
    /// held `RESTORED`. Additive, and absent for every other hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_taken_at: Option<Timestamp>,
}

impl HeldTask {
    /// Project a domain [`oath_core::event::TaskContinuationHeld`].
    #[must_use]
    pub fn from_domain(held: &oath_core::event::TaskContinuationHeld) -> Self {
        Self {
            task_id: held.task_id,
            turn_id: held.turn_id,
            reason: held.reason.into(),
            down_seconds: held.down_seconds,
            in_a_row: held.in_a_row,
            backup_taken_at: held.backup_taken_at,
        }
    }
}

impl SessionSummary {
    /// Project a domain [`Session`] for a client.
    ///
    /// Note what is dropped: the optimistic-concurrency `version`, the active
    /// worker, and the fork event id. A client has no use for any of them, and
    /// publishing them would invite a client to reason about host internals.
    /// The fork's cut is shown as the public cursor of its position instead.
    #[must_use]
    pub fn from_domain(session: &Session) -> Self {
        Self {
            session_id: session.id,
            principal_id: session.principal_id,
            status: session.status.into(),
            forked_from: session.parent_session_id,
            forked_at: session
                .fork_cursor
                .map(|cut| EventCursor::from_global_seq(cut.global_seq)),
            created_at: session.created_at,
            updated_at: session.updated_at,
            workspace: None,
            title: (session.title.as_ref())
                .and_then(|title| title.called())
                .map(str::to_owned),
            objective: None,
            unreadable: None,
            held: None,
        }
    }

    /// What a list calls it: its title, or what it is for where it has none,
    /// as one made before titles were has not.
    #[must_use]
    pub fn called(&self) -> Option<&str> {
        self.title.as_deref().or(self.objective.as_deref())
    }

    /// The same summary, naming the folder the session works in.
    #[must_use]
    pub fn in_workspace(mut self, workspace: Option<String>) -> Self {
        self.workspace = workspace;
        self
    }
}

/// A task as a client sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskSummary {
    /// Stable identity.
    pub task_id: TaskId,
    /// The parent task, for delegated work.
    pub parent_task_id: Option<TaskId>,
    /// What the task is for.
    pub objective: String,
    /// Lifecycle state.
    pub status: TaskState,
    /// The agent currently responsible.
    pub assigned_agent_id: Option<AgentId>,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// Its taints, by kind: it read private data, and each of its sends
    /// outward is asked about. Never cleared within its task. Additive, and
    /// absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taints: Vec<TaskTaintSummary>,
}

/// What a task's taint says, as a client is shown it (converted taint kinds).
/// Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaintKind {
    /// It read from a source its person marked private.
    PrivateData,
}

impl From<oath_core::task::TaintKind> for TaintKind {
    fn from(kind: oath_core::task::TaintKind) -> Self {
        match kind {
            oath_core::task::TaintKind::PrivateData => Self::PrivateData,
        }
    }
}

/// A task's taint, as a client is shown it: what it says, the private
/// integration it came from, by its name where the host still knows it, the
/// read it descends from and the task it passed from. Never what was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskTaintSummary {
    /// What it says.
    pub kind: TaintKind,
    /// The private integration whose data the task read, where it was one's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<oath_core::ids::ExtensionId>,
    /// That integration's configured name, when its record is still known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration: Option<String>,
    /// The site of the web whose data it read, where it was one's: its person is
    /// signed in there for their agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// The read it descends from; absent for a prompt its person invoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<oath_core::ids::OperationId>,
    /// The task it passed from, absent when the task's own read caused it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_task_id: Option<TaskId>,
    /// When it was recorded.
    pub tainted_at: Timestamp,
}

impl TaskTaintSummary {
    /// Whose data it is, in words: `integration notes`, or `example.com, where you are signed in`.
    #[must_use]
    pub fn whose(&self) -> String {
        match (&self.site, &self.integration, self.integration_id) {
            (Some(site), ..) => format!("{site}, where you are signed in"),
            (None, Some(name), _) => format!("integration {name}"),
            (None, None, Some(id)) => format!("integration {id}"),
            (None, None, None) => "a source this host does not name".to_owned(),
        }
    }

    /// The client's view of `taint`, naming its integration by
    /// `integration`'s name when that is its record.
    #[must_use]
    pub fn from_domain(
        taint: &oath_core::task::TaskTaint,
        integration: Option<&oath_core::extension::Extension>,
    ) -> Self {
        Self {
            kind: taint.kind.into(),
            integration_id: taint.source.integration(),
            integration: integration
                .filter(|record| Some(record.id) == taint.source.integration())
                .map(|record| record.identity.name.clone()),
            site: taint.source.site().map(str::to_owned),
            operation_id: taint.operation_id,
            from_task_id: taint.from_task_id,
            tainted_at: taint.tainted_at,
        }
    }
}

impl TaskSummary {
    /// Project a domain [`Task`] and its [`TaskState`] for a client.
    ///
    /// Takes both because the split is a host concern: a client asking "what is
    /// this task and how is it going?" should not have to know that the answer
    /// lives in two records.
    #[must_use]
    pub fn from_domain(task: &Task, state: &DomainTaskState) -> Self {
        Self {
            task_id: task.id,
            parent_task_id: task.parent_task_id,
            objective: task.objective.clone(),
            status: state.status.into(),
            assigned_agent_id: task.assigned_agent_id,
            updated_at: state.updated_at,
            taints: Vec::new(),
        }
    }

    /// The same summary, showing the task's `taints`.
    #[must_use]
    pub fn with_taints(mut self, taints: Vec<TaskTaintSummary>) -> Self {
        self.taints = taints;
        self
    }
}

/// Token and cost totals for a session.
///
/// A figure that nobody reported is absent rather than zero, because a session
/// whose cost is unknown is not a session that cost nothing.
// The rustdoc above is copied into the generated public schema, so it says what
// the values mean rather than where they come from. Internally: this projects
// the sum of `oath_core::inference::Usage`, whose optional fields carry the same
// distinction.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct UsageSummary {
    /// Total input tokens sent fresh: those a provider neither read from its
    /// cache nor wrote to it, which it reports apart.
    pub input_tokens: u64,
    /// Total output tokens.
    pub output_tokens: u64,
    /// Reasoning tokens, where the provider bills them separately.
    pub reasoning_tokens: u64,
    /// Total cost in micro-units of the accounting currency, when it is known.
    ///
    /// Absent means no contributing invocation reported a cost, which is not the
    /// same as a session that cost nothing.
    pub cost_micros: Option<u64>,
    /// Whether every contributing invocation's figures came from the provider.
    ///
    /// False means at least one was the host's estimate.
    pub provider_reported: bool,
    /// How many model invocations contributed.
    pub invocations: u64,
    /// Whether the total has a price, as a turn's does: `UNPRICED` when a
    /// contributing invocation had no cost, so `cost_micros` is not the
    /// whole, `PLAN` when every one was covered by its account's plan.
    /// Absent when nothing contributed; additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priced: Option<Priced>,
    /// Total input tokens read from a provider's cache, where reported;
    /// additive.
    #[serde(default)]
    pub cached_input_tokens: u64,
    /// Total input tokens written to a provider's cache, where reported;
    /// additive.
    #[serde(default)]
    pub cache_write_tokens: u64,
    /// Of the output tokens, those the models thought in, where reported:
    /// counted within them; additive.
    #[serde(default)]
    pub thinking_tokens: u64,
    /// How many calls may have been billed more than is counted here: each sent, and its answer lost or cut
    /// short. Where there is one, `cost_micros` may be less than the whole; additive.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cut_short: u64,
}

impl UsageSummary {
    /// Count what `other` used too.
    pub fn add(&mut self, other: &Self) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.reasoning_tokens += other.reasoning_tokens;
        self.thinking_tokens += other.thinking_tokens;
        self.cached_input_tokens += other.cached_input_tokens;
        self.cache_write_tokens += other.cache_write_tokens;
        self.cut_short += other.cut_short;
        self.cost_micros = match (self.cost_micros, other.cost_micros) {
            (Some(one), Some(more)) => Some(one + more),
            (one, more) => one.or(more),
        };
        self.priced = match (self.priced, other.priced) {
            (Some(one), Some(more)) => {
                let both = oath_core::session::Priced::from(one).and(more.into());
                Some(both.into())
            }
            (one, more) => one.or(more),
        };
        self.provider_reported = (self.provider_reported || self.invocations == 0)
            && (other.provider_reported || other.invocations == 0)
            && self.invocations + other.invocations > 0;
        self.invocations += other.invocations;
    }

    /// Every input token sent: fresh, read from a cache and written to one,
    /// as a turn's own usage is said.
    #[must_use]
    pub const fn sent_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cached_input_tokens)
            .saturating_add(self.cache_write_tokens)
    }
}

/// A root turn's allocation and what it has spent of it, as a snapshot says
/// it: each limit absent where the allocation sets none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TurnAllocationSummary {
    /// The turn.
    pub turn_id: TurnId,
    /// Whether a person watches it, as it was admitted.
    pub intent: TurnIntent,
    /// Whether it is the session's current turn, running or waiting.
    pub current: bool,
    /// The most model calls it may make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_calls: Option<u64>,
    /// The model calls it and its children have made.
    pub model_calls: u64,
    /// The most tool calls it may make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u64>,
    /// The tool calls it and its children have made.
    pub tool_calls: u64,
    /// The most seconds it may run, waiting not counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_running_seconds: Option<u64>,
    /// The seconds it has run.
    pub running_seconds: u64,
}

/// What a client receives when it attaches.
///
/// Attaching returns a coherent snapshot, replay of events after the client's
/// cursor where possible, and a live subscription. The snapshot is therefore
/// always present — it is not an alternative to replay, it is the base the
/// replay applies to.
///
/// The snapshot is a projection, and explicitly **not** the entire event
/// history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSnapshot {
    /// The session itself.
    pub session: SessionSummary,
    /// The root task, when one exists.
    pub root_task: Option<TaskSummary>,
    /// What its own agent says of its work, as it is now: where the session's history is another's before its own, as a
    /// fork's is, its events alone do not tell. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressSummary>,
    /// Tasks currently in flight.
    pub active_tasks: Vec<TaskSummary>,
    /// The agents working the session.
    pub agents: Vec<AgentSummary>,
    /// Turn currently running, if any.
    pub current_turn_id: Option<TurnId>,
    /// Whether that turn waits, for an answer, for another agent or for the session to go on, and runs
    /// nothing of its own meanwhile. Additive: absent with no turn, and from a build that does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_waits: Option<bool>,
    /// The allocation the session's latest root turn was admitted with, and
    /// what it has spent of it; absent for a turn recorded before allocations
    /// were, and from a snapshot of a build before them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_allocation: Option<TurnAllocationSummary>,
    /// Token and cost totals.
    pub usage: UsageSummary,
    /// The session's questions still waiting for an answer, oldest first: what
    /// a client answers with `approval.resolve`.
    #[serde(default)]
    pub pending_approvals: Vec<PendingApproval>,
    /// The session's scope questions still waiting for the person, oldest
    /// first: what a client answers with `memory.answer_scope`.
    #[serde(default)]
    pub pending_memory_questions: Vec<PendingMemoryQuestion>,
    /// The results of children no turn has joined yet, oldest first.
    #[serde(default)]
    pub unread_results: Vec<AgentResultSummary>,
    /// The tasks the session gave agent programs that have not ended, or whose
    /// results no turn has joined yet, oldest first. Additive, and absent when
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub program_tasks: Vec<ProgramTaskSummary>,
    /// The session's change sets that are `CREATED`, `REVIEWED` or
    /// `PUBLISHING`, oldest first: what a client inspects, publishes or
    /// rejects.
    #[serde(default)]
    pub changesets: Vec<PendingChangeset>,
    /// The route the root agent holds now, if it holds one: its lease's
    /// model and provider, never its deployment.
    #[serde(default)]
    pub route: Option<CurrentRoute>,
    /// The person's pin of the session's routing, if there is one.
    #[serde(default)]
    pub route_pin: Option<RoutePinSummary>,
    /// The reasoning level the session's next route decision prefers and
    /// where it comes; absent where the host has no default and the session no
    /// level, and from a snapshot of a build before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ReasoningSummary>,
    /// How fast the session's calls are served, where a person set it; absent
    /// where each deployment's own speed serves them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<CallSpeed>,
    /// The session's operations whose outcome is `UNKNOWN` and that no person
    /// has resolved, oldest first: what a client settles with
    /// `operation.resolve`.
    #[serde(default)]
    pub unknown_operations: Vec<UnknownOperationSummary>,
    /// The session's processes that have not ended, oldest first: never a
    /// command line, an environment or a sandbox.
    #[serde(default)]
    pub processes: Vec<RunningProcess>,
    /// The questions the session's root agent put to its person and that
    /// wait for their answer, oldest first: what a client answers with
    /// `question.answer`.
    #[serde(default)]
    pub pending_questions: Vec<PendingQuestion>,
    /// The calls in the session's waiting turns that wait for their person
    /// to sign in to a remote MCP server, or to consent to more, oldest
    /// first: what a client starts with `integration.sign_in` or declines
    /// with `integration.sign_in.decline`. Never a token. Additive, and absent
    /// when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_sign_ins: Vec<PendingSignIn>,
    /// The project instruction files of the session's folder that changed
    /// while an agent of this host could have written them, and are not
    /// followed until a person accepts each at its digest, by path: what a
    /// client accepts with `instructions.accept`. Only while the folder is
    /// trusted, since an untrusted folder's files are not followed at all.
    /// Additive, and absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unaccepted_instructions: Vec<UnacceptedInstruction>,
    /// The project instruction files at the root of the session's folder,
    /// by name, `AGENTS.md` first, while no person trusts the folder: they
    /// are there and are not followed, so a client tells its person, and
    /// how to trust the folder (`oath workspace trust <folder>`), rather
    /// than leaving only the model told. Never their text, which no untrusted
    /// folder's file is read for. Additive, and absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untrusted_instructions: Vec<String>,
    /// The tools the session's agents selected that are held back, their
    /// server having changed them since a person accepted them, or listed
    /// them after: offered to no model and called by none until a person
    /// accepts each with `integration.tools.accept`. Additive, and absent when
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_back_tools: Vec<HeldBackTool>,
    /// The MCP servers the session's editor offers, each as it is now: those that wait for the person to
    /// let them run among them. Additive, and absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editor_servers: Vec<crate::command::OfferedServerEntry>,
    /// What the sessions used whose conversation this one goes on with after an undo or a redo, the turns that
    /// were undone among it: with `usage`, all that the conversation has used. Additive, and absent for every
    /// other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_before: Option<UsageSummary>,
    /// How full the window of the session's own agent was at its last call, as that call's own frame says
    /// it. Additive, and absent before its first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextFillSummary>,
    /// For a session a restore archived, the session that continues it:
    /// an undo's fork, or the original a redo brought back, followed
    /// through every completed restore to the first session none archived.
    /// Additive, and absent for every session no restore archived, and when a
    /// session on the way was deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued_in: Option<SessionId>,
    /// The position the client should replay from.
    ///
    /// A client that already had a cursor gets replay up to here; one attaching
    /// fresh simply starts here.
    pub cursor: EventCursor,
}

/// What a deployment's adapter speaks, as a client is shown it (converted
/// providers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RouteProvider {
    /// The Anthropic Messages API.
    Anthropic,
    /// OpenAI's Responses API.
    Openai,
    /// Google's Interactions API.
    Google,
    /// A server speaking the Chat Completions wire format.
    OpenaiCompatible,
    /// The deterministic scripted model.
    Scripted,
}

impl From<oath_core::inference::ProviderKind> for RouteProvider {
    fn from(kind: oath_core::inference::ProviderKind) -> Self {
        use oath_core::inference::ProviderKind as K;
        match kind {
            K::Anthropic => Self::Anthropic,
            K::Openai => Self::Openai,
            K::Google => Self::Google,
            K::OpenaiCompatible => Self::OpenaiCompatible,
            K::Scripted => Self::Scripted,
        }
    }
}

impl From<RouteProvider> for oath_core::inference::ProviderKind {
    fn from(provider: RouteProvider) -> Self {
        match provider {
            RouteProvider::Anthropic => Self::Anthropic,
            RouteProvider::Openai => Self::Openai,
            RouteProvider::Google => Self::Google,
            RouteProvider::OpenaiCompatible => Self::OpenaiCompatible,
            RouteProvider::Scripted => Self::Scripted,
        }
    }
}

/// What a pin holds a session's routing to (converted pin kinds): a model by
/// its configured name, or a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RouteTarget {
    /// One model.
    Model {
        /// Its configured name.
        name: String,
    },
    /// One provider.
    Provider {
        /// Which.
        provider: RouteProvider,
    },
}

impl RouteTarget {
    /// The domain's kind and target for this.
    #[must_use]
    pub fn to_domain(&self) -> (oath_core::session::RoutePinKind, String) {
        use oath_core::session::RoutePinKind;
        match self {
            Self::Model { name } => (RoutePinKind::Model, name.clone()),
            Self::Provider { provider } => (
                RoutePinKind::Provider,
                oath_core::inference::ProviderKind::from(*provider)
                    .config_name()
                    .to_owned(),
            ),
        }
    }
}

/// The reasoning level a session's turns prefer, as a client is shown it: met
/// exactly where the deployment a turn is routed to offers it, and otherwise by
/// the nearest level it offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReasoningSummary {
    /// The level.
    pub level: ReasoningEffort,
    /// Where it comes from.
    pub source: ReasoningSource,
    /// Who set it, for a session's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_by: Option<PrincipalId>,
    /// When, for a session's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_at: Option<Timestamp>,
}

impl ReasoningSummary {
    /// The level in effect for a session whose own is `own`, on a host
    /// whose default is `default`: the session's where a person set one,
    /// the host's otherwise, none with neither.
    #[must_use]
    pub fn in_effect(
        own: Option<&oath_core::session::SessionReasoning>,
        default: Option<oath_core::inference::ReasoningIntensity>,
    ) -> Option<Self> {
        match own {
            Some(own) => Some(Self {
                level: own.level.into(),
                source: ReasoningSource::Session,
                set_by: Some(own.principal_id),
                set_at: Some(own.set_at),
            }),
            None => default.map(|level| Self {
                level: level.into(),
                source: ReasoningSource::Host,
                set_by: None,
                set_at: None,
            }),
        }
    }
}

/// Where a session's reasoning level comes. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasoningSource {
    /// A person set it for the session.
    Session,
    /// The host's default, `[turn] reasoning` in `config.toml`.
    Host,
}

/// A person's pin of a session's routing, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RoutePinSummary {
    /// What it holds the session to.
    pub target: RouteTarget,
    /// Who set it.
    pub set_by: PrincipalId,
    /// When.
    pub set_at: Timestamp,
}

impl RoutePinSummary {
    /// The client's view of `pin`; none for a provider pin naming no
    /// provider kind, which the host never records.
    #[must_use]
    pub fn from_domain(pin: &oath_core::session::RoutePin) -> Option<Self> {
        use oath_core::session::RoutePinKind;
        let target = match pin.kind {
            RoutePinKind::Model => RouteTarget::Model {
                name: pin.target.clone(),
            },
            RoutePinKind::Provider => RouteTarget::Provider {
                provider: oath_core::inference::ProviderKind::from_config_name(&pin.target)?.into(),
            },
        };
        Some(Self {
            target,
            set_by: pin.principal_id,
            set_at: pin.set_at,
        })
    }
}

/// The route an agent holds, as a person is shown it: its model's
/// configured name and its provider, with no deployment's identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CurrentRoute {
    /// The model's configured name.
    pub model: String,
    /// What its deployment's adapter speaks.
    pub provider: RouteProvider,
}

/// A question waiting for a person's answer, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PendingApproval {
    /// What `approval.resolve` names.
    pub approval_id: ApprovalRequestId,
    /// The operation it stalls, when it stalls one, as `approval.requested`
    /// names it, so a client that attaches after the question was raised can
    /// show it beside the tool call it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<oath_core::ids::OperationId>,
    /// The agent it is for, as `approval.requested` names it.
    pub agent_id: AgentId,
    /// The agent program's task it is for, where one asks, as `approval.requested` names it. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<oath_core::ids::ProgramTaskId>,
    /// The capability asked for, in its textual form.
    pub capability: String,
    /// What it would apply to, described.
    pub resource: String,
    /// Why it is asked for: the concrete action.
    pub reason: String,
    /// How much is at stake, as far as anything has rated it.
    pub risk: ApprovalRiskLevel,
    /// When it was raised.
    pub created_at: Timestamp,
    /// When it stops being answerable, if it does.
    pub expires_at: Option<Timestamp>,
    /// The integration or executable skill whose call asked, by its identity,
    /// so a person sees what is asking and at which version. Absent for every
    /// other request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<ApprovalExtension>,
    /// The taint it is asked for, when the built-in taint rule asked it:
    /// its task read private data, named here with its source, and it is
    /// answered once, for its task, or denied. Absent for every other request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<TaskTaintSummary>,
    /// What the call it stalls sends: the arguments its
    /// `tool.call.requested` recorded, joined by its operation, so a person
    /// answers what will actually be sent and not a tool's name alone. Joined
    /// wherever a snapshot or an `approval.requested` frame is projected
    /// ([`Self::with_arguments`], [`crate::event_body::join_arguments`]);
    /// absent for a request that stalls no operation, and for one whose call
    /// the ledger does not hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<ApprovalArguments>,
    /// What each answer the host would take reaches, before it is chosen: the
    /// grant or the standing rule it would make, read from what the host would
    /// mint, one entry for each answer [`Self::offers`], in the order deny,
    /// once, task, session, policy ([`Self::with_reach`]). Additive: empty, so
    /// absent, where the host could not read what a standing rule would apply
    /// to, and from a host that predates this field. A client offers its person
    /// no answer whose reach it was not given, `deny` alone excepted, which
    /// makes nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reach: Vec<ApprovalReach>,
}

/// What one answer to a question reaches, as a person is shown it before
/// choosing it: the answer, how long what it makes lasts, and what it would
/// apply to, described as the grant or the rule it makes would be. A denial
/// makes neither, so it names no `lasts` and no `resource`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalReach {
    /// The answer.
    pub answer: ApprovalAnswer,
    /// How long what it makes lasts; absent for a denial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lasts: Option<ReachLifetime>,
    /// What it would apply to, described; absent for a denial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl ApprovalReach {
    /// Every answer `offered` takes, in the order deny, once, task,
    /// session, policy, each with what it reaches: `asked`, the question's
    /// resource described, for the three that mint a grant over it, and
    /// `standing`, the standing rule's scope described, for `policy`. A denial
    /// reaches nothing.
    #[must_use]
    pub fn of_each(
        offered: impl Fn(ApprovalAnswer) -> bool,
        asked: &str,
        standing: &str,
    ) -> Vec<Self> {
        [
            ApprovalAnswer::Denied,
            ApprovalAnswer::AllowedOnce,
            ApprovalAnswer::AllowedTask,
            ApprovalAnswer::AllowedSession,
            ApprovalAnswer::AllowedPolicy,
        ]
        .into_iter()
        .filter(|answer| offered(*answer))
        .map(|answer| {
            let lasts = ReachLifetime::of(answer);
            Self {
                answer,
                lasts,
                resource: lasts.map(|lasts| match lasts {
                    ReachLifetime::Standing => standing.to_owned(),
                    ReachLifetime::Call | ReachLifetime::Task | ReachLifetime::Session => {
                        asked.to_owned()
                    }
                }),
            }
        })
        .collect()
    }
}

/// How long what an answer makes lasts, as the wire describes it. A wire
/// vocabulary of the protocol's own, a person's reading grant lifetimes for the
/// four answers that make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReachLifetime {
    /// This call only.
    Call,
    /// Until the task ends.
    Task,
    /// Until the session ends.
    Session,
    /// A standing rule for the person, in every session, until withdrawn.
    Standing,
}

impl ReachLifetime {
    /// How long what `answer` makes lasts; `None` for a denial, which makes
    /// nothing.
    #[must_use]
    pub const fn of(answer: ApprovalAnswer) -> Option<Self> {
        match answer {
            ApprovalAnswer::Denied => None,
            ApprovalAnswer::AllowedOnce => Some(Self::Call),
            ApprovalAnswer::AllowedTask => Some(Self::Task),
            ApprovalAnswer::AllowedSession => Some(Self::Session),
            ApprovalAnswer::AllowedPolicy => Some(Self::Standing),
        }
    }
}

/// A call's arguments as a question shows them: the text when the call
/// recorded them inline, and otherwise the artifact they are in with its
/// bounded preview, as `tool.call.requested`'s frame carries them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum ApprovalArguments {
    /// Recorded inline.
    Inline {
        /// The arguments, as the call recorded them.
        text: String,
    },
    /// Recorded as an artifact.
    Stored {
        /// The artifact they are in.
        artifact_id: ArtifactId,
        /// Its bounded preview.
        preview: String,
    },
}

impl ApprovalArguments {
    /// What the call of the operation a question stalls sends: `requested`,
    /// when it is that operation's `tool.call.requested`; nothing for a
    /// question that stalls no operation or a record of another. The one join,
    /// for a snapshot's question and a frame's.
    #[must_use]
    pub fn joined(
        operation_id: Option<oath_core::ids::OperationId>,
        requested: Option<&oath_core::event::ToolCallRequested>,
    ) -> Option<Self> {
        requested
            .filter(|requested| operation_id == Some(requested.operation_id))
            .map(|requested| Self::from_content(&requested.arguments))
    }

    /// The arguments `reference` holds, as a client is shown them.
    #[must_use]
    pub fn from_content(reference: &oath_core::event::ContentRef) -> Self {
        match reference {
            oath_core::event::ContentRef::Inline { text, .. } => {
                Self::Inline { text: text.clone() }
            }
            oath_core::event::ContentRef::Artifact {
                artifact_id,
                digest_text,
                ..
            } => Self::Stored {
                artifact_id: *artifact_id,
                preview: digest_text.clone(),
            },
        }
    }
}

/// The extension a question was raised for, as a person is shown it: its
/// identity, never where it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalExtension {
    /// The extension.
    pub extension_id: oath_core::ids::ExtensionId,
    /// What it is.
    pub class: ExtensionKind,
    /// Its publisher, a label.
    pub publisher: String,
    /// Its name.
    pub name: String,
    /// Its version: for an executable skill, the installed one, which is what
    /// runs.
    pub version: String,
    /// That version's digest, algorithm-tagged.
    pub digest: String,
}

impl PendingApproval {
    /// The client's view of a pending request, with no extension named.
    #[must_use]
    pub fn from_domain(request: &ApprovalRequest) -> Self {
        Self::from_domain_with(request, None)
    }

    /// The client's view of a pending request, naming `extension`, the
    /// record of the request's `extension_id`, when one was read. A record
    /// of another extension, or of a class with no wire value, names none.
    #[must_use]
    pub fn from_domain_with(
        request: &ApprovalRequest,
        extension: Option<&oath_core::extension::Extension>,
    ) -> Self {
        let extension = extension.filter(|e| request.extension_id == Some(e.id));
        let shown = extension.and_then(|record| {
            let identity = record
                .installed_identity
                .as_ref()
                .unwrap_or(&record.identity);
            Some(ApprovalExtension {
                extension_id: record.id,
                class: ExtensionKind::try_from(identity.class).ok()?,
                publisher: identity.publisher.clone(),
                name: identity.name.clone(),
                version: identity.version.clone(),
                digest: identity.digest.to_string(),
            })
        });
        Self {
            approval_id: request.id,
            operation_id: request.operation_id,
            agent_id: request.requesting_agent_id,
            program_task_id: None,
            capability: request.capability.to_string(),
            resource: describe_resource(&request.resource_scope, extension),
            reason: request.reason.clone(),
            risk: request.risk.into(),
            created_at: request.created_at,
            expires_at: request.expires_at,
            extension: shown,
            taint: None,
            arguments: None,
            reach: Vec::new(),
        }
    }

    /// The same question, naming the taint it was asked for, `taint`, its
    /// task's record of the kind the request names. A request asked for no
    /// taint, or a record of another task or kind, names none.
    #[must_use]
    pub fn with_taint(
        mut self,
        request: &ApprovalRequest,
        taint: Option<&oath_core::task::TaskTaint>,
        integration: Option<&oath_core::extension::Extension>,
    ) -> Self {
        self.taint = taint
            .filter(|taint| request.taint == Some(taint.kind) && taint.task_id == request.task_id)
            .map(|taint| TaskTaintSummary::from_domain(taint, integration));
        self
    }

    /// The same question, naming what its call sends: `requested`, the
    /// `tool.call.requested` of the operation the request stalls. A request
    /// that stalls no operation, or a record of another operation, names
    /// none.
    #[must_use]
    pub fn with_arguments(
        mut self,
        request: &ApprovalRequest,
        requested: Option<&oath_core::event::ToolCallRequested>,
    ) -> Self {
        self.arguments = ApprovalArguments::joined(request.operation_id, requested);
        self
    }

    /// The same question, naming what each answer it offers reaches: `once`,
    /// `task` and `session` the grant each mints, over the resource asked
    /// about, and `policy` the standing rule it makes, over `standing`, the
    /// scope the approval desk scopes that rule to
    /// (`oath_execution::approval::standing_scope`, which the desk's rule reads
    /// too), described as the question's resource is, naming `extension` when
    /// it is the request's.
    #[must_use]
    pub fn with_reach(
        mut self,
        request: &ApprovalRequest,
        standing: &ResourceScope,
        extension: Option<&oath_core::extension::Extension>,
    ) -> Self {
        let extension = extension.filter(|e| request.extension_id == Some(e.id));
        self.reach = ApprovalReach::of_each(
            |answer| self.offers(answer),
            &self.resource,
            &describe_resource(standing, extension),
        );
        self
    }

    /// The answers a client offers its person for this question, by the
    /// host's own rule ([`oath_core::capability::answer_offered_for`]): a
    /// secret's value once or denied, a tainted task's send once, for its
    /// task, or denied, every other question every answer.
    #[must_use]
    pub fn offers(&self, answer: ApprovalAnswer) -> bool {
        self.capability
            .parse::<oath_core::capability::Capability>()
            .map_or(true, |capability| {
                oath_core::capability::answer_offered_for(
                    &capability,
                    self.taint
                        .as_ref()
                        .map(|_| oath_core::task::TaintKind::PrivateData),
                    answer.into(),
                )
            })
    }
}

/// What a question's resource scope is, as a person is shown it: a
/// snapshot's pending approval and `approval.requested` alike. An integration
/// is named by `extension` when it is that integration's record, and by its
/// identity otherwise.
#[must_use]
pub fn describe_resource(
    scope: &ResourceScope,
    extension: Option<&oath_core::extension::Extension>,
) -> String {
    match scope {
        ResourceScope::Workspace { workspace_id } => format!("workspace {workspace_id}"),
        ResourceScope::Task { task_id } => format!("task {task_id}"),
        ResourceScope::Nothing => "nothing".to_owned(),
        ResourceScope::Integration {
            integration_id,
            item,
        } => {
            let integration = extension
                .filter(|e| e.id == *integration_id)
                .map_or_else(|| integration_id.to_string(), |e| visible(&e.identity.name));
            // A resource's URI and a prompt's name are a server's words: each
            // line break or control character shown escaped, so a question
            // reads as one line whatever the server named, and each character
            // no person can see shown escaped too, a tool's name among them.
            match item {
                Some(IntegrationItem::Tool(tool)) => {
                    format!("tool {} of integration {integration}", visible(tool))
                }
                Some(IntegrationItem::Resource(uri)) => {
                    format!("resource {} of integration {integration}", visible(uri))
                }
                Some(IntegrationItem::Prompt(prompt)) => {
                    format!("prompt {} of integration {integration}", visible(prompt))
                }
                None => format!("integration {integration}"),
            }
        }
        // The design scopes, each named as what is approved: the destinations a
        // process may reach, the binding it may use or have the value of, the
        // protected path a write reaches. Eight destinations at most, a size a
        // question can be read at.
        ResourceScope::Network { destinations } => {
            let named: Vec<String> = destinations.iter().map(ToString::to_string).collect();
            match named.as_slice() {
                [] => "no destination".to_owned(),
                [one] => format!("destination {one}"),
                many => format!("destinations {}", many.join(", ")),
            }
        }
        ResourceScope::Credential { binding_id } => format!("credential binding {binding_id}"),
        ResourceScope::WorkspacePath { workspace_id, path } => {
            format!("{} in workspace {workspace_id}", visible(path))
        }
        ResourceScope::Search { by } => match by.strip_prefix("deployment:") {
            Some(name) => format!("the web, by deployment {}", visible(name)),
            None => format!("the web, by {}", visible(by)),
        },
        // A scope added later is not described until someone decides how.
        _ => "another resource".to_owned(),
    }
}

/// `text` as a person may be shown it on one line: a control character,
/// which a path may hold, and every character no person can see or that
/// reorders what they see, written as its escape
/// ([`oath_core::text::reveal`]), so it cannot end the line a question is on,
/// hide part of it, or make another look like the host's.
fn visible(text: &str) -> String {
    oath_core::text::reveal(text).into_owned()
}

/// How much a question puts at stake (risk, in the protocol's own spelling).
/// Explanatory only; it authorizes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalRiskLevel {
    /// Little.
    Low,
    /// Some.
    Medium,
    /// Much.
    High,
    /// The most.
    Critical,
    /// Nothing has rated it.
    Unknown,
}

impl From<ApprovalRisk> for ApprovalRiskLevel {
    fn from(risk: ApprovalRisk) -> Self {
        match risk {
            ApprovalRisk::Low => Self::Low,
            ApprovalRisk::Medium => Self::Medium,
            ApprovalRisk::High => Self::High,
            ApprovalRisk::Critical => Self::Critical,
            ApprovalRisk::Unknown => Self::Unknown,
        }
    }
}

/// A reference to bulk content, for clients that want to fetch it.
///
/// Large content is referenced, never inlined, and the summary is what a client
/// shows until someone asks for more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ArtifactSummary {
    /// Stable identity.
    pub artifact_id: ArtifactId,
    /// Media type of the content.
    pub mime_type: String,
    /// Size in bytes.
    pub size: u64,
    /// A bounded description a client can show without fetching anything.
    pub preview: String,
}

// ── Context and memory inspection ────────────────────────────
//
// `context.inspect` and `memory.inspect` carry these, each a deliberate copy
// of a domain vocabulary converted at the boundary. Three domain vocabularies
// are `#[non_exhaustive]`, so their conversion is fallible: a value this build
// does not map is refused rather than passed through, and
// `every_domain_value_has_a_wire_value` fails until it is mapped.

/// A domain value this build has no wire value for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{vocabulary} value {value} has no wire value in this build")]
pub struct UnmappedValue {
    /// Which vocabulary.
    pub vocabulary: &'static str,
    /// The value, as the domain names it.
    pub value: String,
}

/// What a fragment is to the compiler, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextFragmentKind {
    /// `Policy`.
    Policy,
    /// `UserIntent`.
    UserIntent,
    /// `TaskState`.
    TaskState,
    /// `TaskConstraint`.
    TaskConstraint,
    /// `Plan`.
    Plan,
    /// `ProjectInstruction`.
    ProjectInstruction,
    /// `Skill`.
    Skill,
    /// `WorkingMemory`.
    WorkingMemory,
    /// `Code`.
    Code,
    /// `ToolObservation`.
    ToolObservation,
    /// `Transcript`.
    Transcript,
    /// `Memory`.
    Memory,
    /// `AgentResult`.
    AgentResult,
    /// `Checkpoint`.
    Checkpoint,
    /// `ArtifactGist`.
    ArtifactGist,
    /// `AgentMessage`.
    AgentMessage,
    /// `ExtensionCatalog`.
    ExtensionCatalog,
    /// `EditorContext`.
    EditorContext,
    /// `ProfileInstruction`.
    ProfileInstruction,
    /// `IntegrationPrompt`.
    IntegrationPrompt,
}

impl TryFrom<oath_core::context::FragmentKind> for ContextFragmentKind {
    type Error = UnmappedValue;

    fn try_from(value: oath_core::context::FragmentKind) -> Result<Self, Self::Error> {
        Ok(match value {
            oath_core::context::FragmentKind::Policy => Self::Policy,
            oath_core::context::FragmentKind::UserIntent => Self::UserIntent,
            oath_core::context::FragmentKind::TaskState => Self::TaskState,
            oath_core::context::FragmentKind::TaskConstraint => Self::TaskConstraint,
            oath_core::context::FragmentKind::Plan => Self::Plan,
            oath_core::context::FragmentKind::ProjectInstruction => Self::ProjectInstruction,
            oath_core::context::FragmentKind::Skill => Self::Skill,
            oath_core::context::FragmentKind::WorkingMemory => Self::WorkingMemory,
            oath_core::context::FragmentKind::Code => Self::Code,
            oath_core::context::FragmentKind::ToolObservation => Self::ToolObservation,
            oath_core::context::FragmentKind::Transcript => Self::Transcript,
            oath_core::context::FragmentKind::Memory => Self::Memory,
            oath_core::context::FragmentKind::AgentResult => Self::AgentResult,
            oath_core::context::FragmentKind::Checkpoint => Self::Checkpoint,
            oath_core::context::FragmentKind::ArtifactGist => Self::ArtifactGist,
            oath_core::context::FragmentKind::AgentMessage => Self::AgentMessage,
            oath_core::context::FragmentKind::ExtensionCatalog => Self::ExtensionCatalog,
            oath_core::context::FragmentKind::EditorContext => Self::EditorContext,
            oath_core::context::FragmentKind::ProfileInstruction => Self::ProfileInstruction,
            oath_core::context::FragmentKind::IntegrationPrompt => Self::IntegrationPrompt,
            other => {
                return Err(UnmappedValue {
                    vocabulary: "ContextFragmentKind",
                    value: format!("{other:?}"),
                });
            }
        })
    }
}

/// A fragment's semantic role when rendered, `semantic_role`, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextRole {
    /// `SystemPolicy`.
    SystemPolicy,
    /// `AgentContract`.
    AgentContract,
    /// `CurrentUser`.
    CurrentUser,
    /// `ProjectInstruction`.
    ProjectInstruction,
    /// `TaskState`.
    TaskState,
    /// `Skill`.
    Skill,
    /// `MemoryEvidence`.
    MemoryEvidence,
    /// `ToolObservation`.
    ToolObservation,
    /// `Transcript`.
    Transcript,
    /// `AgentResult`.
    AgentResult,
    /// `WorkingMemory`.
    WorkingMemory,
    /// `AgentMessage`.
    AgentMessage,
    /// `ExtensionCatalog`.
    ExtensionCatalog,
    /// `EditorContext`.
    EditorContext,
    /// `IntegrationPrompt`.
    IntegrationPrompt,
    /// `UserConstraint`.
    UserConstraint,
}

impl TryFrom<oath_core::context::SemanticRole> for ContextRole {
    type Error = UnmappedValue;

    fn try_from(value: oath_core::context::SemanticRole) -> Result<Self, Self::Error> {
        Ok(match value {
            oath_core::context::SemanticRole::SystemPolicy => Self::SystemPolicy,
            oath_core::context::SemanticRole::AgentContract => Self::AgentContract,
            oath_core::context::SemanticRole::CurrentUser => Self::CurrentUser,
            oath_core::context::SemanticRole::ProjectInstruction => Self::ProjectInstruction,
            oath_core::context::SemanticRole::TaskState => Self::TaskState,
            oath_core::context::SemanticRole::Skill => Self::Skill,
            oath_core::context::SemanticRole::MemoryEvidence => Self::MemoryEvidence,
            oath_core::context::SemanticRole::ToolObservation => Self::ToolObservation,
            oath_core::context::SemanticRole::Transcript => Self::Transcript,
            oath_core::context::SemanticRole::AgentResult => Self::AgentResult,
            oath_core::context::SemanticRole::WorkingMemory => Self::WorkingMemory,
            oath_core::context::SemanticRole::AgentMessage => Self::AgentMessage,
            oath_core::context::SemanticRole::ExtensionCatalog => Self::ExtensionCatalog,
            oath_core::context::SemanticRole::EditorContext => Self::EditorContext,
            oath_core::context::SemanticRole::IntegrationPrompt => Self::IntegrationPrompt,
            oath_core::context::SemanticRole::UserConstraint => Self::UserConstraint,
            other => {
                return Err(UnmappedValue {
                    vocabulary: "ContextRole",
                    value: format!("{other:?}"),
                });
            }
        })
    }
}

/// How much of a fragment was rendered, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextFidelity {
    /// `Absent`.
    Absent,
    /// `Pointer`.
    Pointer,
    /// `Gist`.
    Gist,
    /// `Compact`.
    Compact,
    /// `Relevant`.
    Relevant,
    /// `Full`.
    Full,
}

impl TryFrom<oath_core::context::Fidelity> for ContextFidelity {
    type Error = UnmappedValue;

    fn try_from(value: oath_core::context::Fidelity) -> Result<Self, Self::Error> {
        Ok(match value {
            oath_core::context::Fidelity::Absent => Self::Absent,
            oath_core::context::Fidelity::Pointer => Self::Pointer,
            oath_core::context::Fidelity::Gist => Self::Gist,
            oath_core::context::Fidelity::Compact => Self::Compact,
            oath_core::context::Fidelity::Relevant => Self::Relevant,
            oath_core::context::Fidelity::Full => Self::Full,
            other => {
                return Err(UnmappedValue {
                    vocabulary: "ContextFidelity",
                    value: format!("{other:?}"),
                });
            }
        })
    }
}

/// A fragment's context authority, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextStanding {
    /// `ExternalEvidence`.
    ExternalEvidence,
    /// `SkillContribution`.
    SkillContribution,
    /// `RetrievedMemory`.
    RetrievedMemory,
    /// `ActiveTaskState`.
    ActiveTaskState,
    /// `TrustedProjectPolicy`.
    TrustedProjectPolicy,
    /// `UserConstraint`: the constraints the person set, above a trusted
    /// project's instructions, additive `EXTERNAL_AGENT_ASSERTION` was.
    UserConstraint,
    /// `CurrentUserInstruction`.
    CurrentUserInstruction,
    /// `AdminSystemPolicy`.
    AdminSystemPolicy,
}

impl From<oath_core::context::ContextAuthority> for ContextStanding {
    fn from(value: oath_core::context::ContextAuthority) -> Self {
        match value {
            oath_core::context::ContextAuthority::ExternalEvidence => Self::ExternalEvidence,
            oath_core::context::ContextAuthority::SkillContribution => Self::SkillContribution,
            oath_core::context::ContextAuthority::RetrievedMemory => Self::RetrievedMemory,
            oath_core::context::ContextAuthority::ActiveTaskState => Self::ActiveTaskState,
            oath_core::context::ContextAuthority::TrustedProjectPolicy => {
                Self::TrustedProjectPolicy
            }
            oath_core::context::ContextAuthority::UserConstraint => Self::UserConstraint,
            oath_core::context::ContextAuthority::CurrentUserInstruction => {
                Self::CurrentUserInstruction
            }
            oath_core::context::ContextAuthority::AdminSystemPolicy => Self::AdminSystemPolicy,
        }
    }
}

/// A fragment's priority class, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextClass {
    /// `RecoverableDetail`.
    RecoverableDetail,
    /// `HistoricalContext`.
    HistoricalContext,
    /// `RecentTail`.
    RecentTail,
    /// `WorkingSet`.
    WorkingSet,
    /// `Anchors`.
    Anchors,
    /// `CurrentIntent`.
    CurrentIntent,
    /// `Policy`.
    Policy,
}

impl From<oath_core::context::ContextPriority> for ContextClass {
    fn from(value: oath_core::context::ContextPriority) -> Self {
        match value {
            oath_core::context::ContextPriority::RecoverableDetail => Self::RecoverableDetail,
            oath_core::context::ContextPriority::HistoricalContext => Self::HistoricalContext,
            oath_core::context::ContextPriority::RecentTail => Self::RecentTail,
            oath_core::context::ContextPriority::WorkingSet => Self::WorkingSet,
            oath_core::context::ContextPriority::Anchors => Self::Anchors,
            oath_core::context::ContextPriority::CurrentIntent => Self::CurrentIntent,
            oath_core::context::ContextPriority::Policy => Self::Policy,
        }
    }
}

/// Whether a manifest's excluded list is the whole of what was left out. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExclusionCoverage {
    /// `Complete`.
    Complete,
    /// `Sampled`.
    Sampled,
    /// `Unknown`.
    Unknown,
}

impl From<oath_core::context::CandidateCoverage> for ExclusionCoverage {
    fn from(value: oath_core::context::CandidateCoverage) -> Self {
        match value {
            oath_core::context::CandidateCoverage::Complete => Self::Complete,
            oath_core::context::CandidateCoverage::Sampled => Self::Sampled,
            oath_core::context::CandidateCoverage::Unknown => Self::Unknown,
        }
    }
}

/// How a memory was recalled. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecallPathKind {
    /// `Ambient`.
    Ambient,
    /// `Proactive`.
    Proactive,
    /// `Explicit`.
    Explicit,
}

impl From<oath_core::event::RecallPath> for RecallPathKind {
    fn from(value: oath_core::event::RecallPath) -> Self {
        match value {
            oath_core::event::RecallPath::Ambient => Self::Ambient,
            oath_core::event::RecallPath::Proactive => Self::Proactive,
            oath_core::event::RecallPath::Explicit => Self::Explicit,
        }
    }
}

/// A channel a recall ran. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecallChannelKind {
    /// `Exact`.
    Exact,
    /// `Lexical`.
    Lexical,
    /// `Semantic`.
    Semantic,
}

impl From<oath_core::event::RecallChannel> for RecallChannelKind {
    fn from(value: oath_core::event::RecallChannel) -> Self {
        match value {
            oath_core::event::RecallChannel::Exact => Self::Exact,
            oath_core::event::RecallChannel::Lexical => Self::Lexical,
            oath_core::event::RecallChannel::Semantic => Self::Semantic,
        }
    }
}

/// Whether a memory is established, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryVeracity {
    /// `Unverified`.
    Unverified,
    /// `Verified`.
    Verified,
    /// `Retracted`.
    Retracted,
}

impl From<oath_core::memory::Veracity> for MemoryVeracity {
    fn from(value: oath_core::memory::Veracity) -> Self {
        match value {
            oath_core::memory::Veracity::Unverified => Self::Unverified,
            oath_core::memory::Veracity::Verified => Self::Verified,
            oath_core::memory::Veracity::Retracted => Self::Retracted,
        }
    }
}

impl From<MemoryVeracity> for oath_core::memory::Veracity {
    fn from(value: MemoryVeracity) -> Self {
        match value {
            MemoryVeracity::Unverified => Self::Unverified,
            MemoryVeracity::Verified => Self::Verified,
            MemoryVeracity::Retracted => Self::Retracted,
        }
    }
}

/// Whether a memory is current, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryCurrency {
    /// `Active`.
    Active,
    /// `Superseded`.
    Superseded,
    /// `Expired`.
    Expired,
}

impl From<oath_core::memory::Currency> for MemoryCurrency {
    fn from(value: oath_core::memory::Currency) -> Self {
        match value {
            oath_core::memory::Currency::Active => Self::Active,
            oath_core::memory::Currency::Superseded => Self::Superseded,
            oath_core::memory::Currency::Expired => Self::Expired,
        }
    }
}

impl From<MemoryCurrency> for oath_core::memory::Currency {
    fn from(value: MemoryCurrency) -> Self {
        match value {
            MemoryCurrency::Active => Self::Active,
            MemoryCurrency::Superseded => Self::Superseded,
            MemoryCurrency::Expired => Self::Expired,
        }
    }
}

/// A kind of scope binding, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryScopeKind {
    /// `Global`.
    Global,
    /// `User`.
    User,
    /// `Project`.
    Project,
    /// `Task`.
    Task,
    /// `Session`.
    Session,
}

impl From<oath_core::memory::ScopeKind> for MemoryScopeKind {
    fn from(value: oath_core::memory::ScopeKind) -> Self {
        match value {
            oath_core::memory::ScopeKind::Global => Self::Global,
            oath_core::memory::ScopeKind::User => Self::User,
            oath_core::memory::ScopeKind::Project => Self::Project,
            oath_core::memory::ScopeKind::Task => Self::Task,
            oath_core::memory::ScopeKind::Session => Self::Session,
        }
    }
}

impl From<MemoryScopeKind> for oath_core::memory::ScopeKind {
    fn from(value: MemoryScopeKind) -> Self {
        match value {
            MemoryScopeKind::Global => Self::Global,
            MemoryScopeKind::User => Self::User,
            MemoryScopeKind::Project => Self::Project,
            MemoryScopeKind::Task => Self::Task,
            MemoryScopeKind::Session => Self::Session,
        }
    }
}

/// Where a claim's support comes from, as the wire spells it. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceStanding {
    /// `Speculation`.
    Speculation,
    /// `ExternalAgentAssertion`.
    ExternalAgentAssertion,
    /// `SubagentInference`.
    SubagentInference,
    /// `AgentInference`.
    AgentInference,
    /// `MultiAgentInference`.
    MultiAgentInference,
    /// `ExternalSource`.
    ExternalSource,
    /// `AuthoritativeExternal`.
    AuthoritativeExternal,
    /// `RepositoryDirect`.
    RepositoryDirect,
    /// `TestReproduced`.
    TestReproduced,
    /// `ToolDirectObservation`.
    ToolDirectObservation,
    /// `UserConfirmed`.
    UserConfirmed,
    /// `UserExplicit`.
    UserExplicit,
}

impl From<oath_core::authority::EvidenceAuthority> for EvidenceStanding {
    fn from(value: oath_core::authority::EvidenceAuthority) -> Self {
        match value {
            oath_core::authority::EvidenceAuthority::Speculation => Self::Speculation,
            oath_core::authority::EvidenceAuthority::ExternalAgentAssertion => {
                Self::ExternalAgentAssertion
            }
            oath_core::authority::EvidenceAuthority::SubagentInference => Self::SubagentInference,
            oath_core::authority::EvidenceAuthority::AgentInference => Self::AgentInference,
            oath_core::authority::EvidenceAuthority::MultiAgentInference => {
                Self::MultiAgentInference
            }
            oath_core::authority::EvidenceAuthority::ExternalSource => Self::ExternalSource,
            oath_core::authority::EvidenceAuthority::AuthoritativeExternal => {
                Self::AuthoritativeExternal
            }
            oath_core::authority::EvidenceAuthority::RepositoryDirect => Self::RepositoryDirect,
            oath_core::authority::EvidenceAuthority::TestReproduced => Self::TestReproduced,
            oath_core::authority::EvidenceAuthority::ToolDirectObservation => {
                Self::ToolDirectObservation
            }
            oath_core::authority::EvidenceAuthority::UserConfirmed => Self::UserConfirmed,
            oath_core::authority::EvidenceAuthority::UserExplicit => Self::UserExplicit,
        }
    }
}

/// How a piece of evidence bears on a memory. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceRelationKind {
    /// `Supports`.
    Supports,
    /// `Contradicts`.
    Contradicts,
    /// `DerivedFrom`.
    DerivedFrom,
    /// `Verifies`.
    Verifies,
    /// `Invalidates`.
    Invalidates,
    /// `Contextualizes`.
    Contextualizes,
}

impl From<oath_core::memory::EvidenceRelation> for EvidenceRelationKind {
    fn from(value: oath_core::memory::EvidenceRelation) -> Self {
        match value {
            oath_core::memory::EvidenceRelation::Supports => Self::Supports,
            oath_core::memory::EvidenceRelation::Contradicts => Self::Contradicts,
            oath_core::memory::EvidenceRelation::DerivedFrom => Self::DerivedFrom,
            oath_core::memory::EvidenceRelation::Verifies => Self::Verifies,
            oath_core::memory::EvidenceRelation::Invalidates => Self::Invalidates,
            oath_core::memory::EvidenceRelation::Contextualizes => Self::Contextualizes,
        }
    }
}

/// How two memories relate. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryLink {
    /// `Supports`.
    Supports,
    /// `Contradicts`.
    Contradicts,
    /// `Supersedes`.
    Supersedes,
    /// `DerivedFrom`.
    DerivedFrom,
    /// `DependsOn`.
    DependsOn,
    /// `RelatesTo`.
    RelatesTo,
    /// `CausedBy`.
    CausedBy,
    /// `ResolvedBy`.
    ResolvedBy,
    /// `Implements`.
    Implements,
    /// `PartOf`.
    PartOf,
}

impl From<oath_core::memory::MemoryRelationKind> for MemoryLink {
    fn from(value: oath_core::memory::MemoryRelationKind) -> Self {
        match value {
            oath_core::memory::MemoryRelationKind::Supports => Self::Supports,
            oath_core::memory::MemoryRelationKind::Contradicts => Self::Contradicts,
            oath_core::memory::MemoryRelationKind::Supersedes => Self::Supersedes,
            oath_core::memory::MemoryRelationKind::DerivedFrom => Self::DerivedFrom,
            oath_core::memory::MemoryRelationKind::DependsOn => Self::DependsOn,
            oath_core::memory::MemoryRelationKind::RelatesTo => Self::RelatesTo,
            oath_core::memory::MemoryRelationKind::CausedBy => Self::CausedBy,
            oath_core::memory::MemoryRelationKind::ResolvedBy => Self::ResolvedBy,
            oath_core::memory::MemoryRelationKind::Implements => Self::Implements,
            oath_core::memory::MemoryRelationKind::PartOf => Self::PartOf,
        }
    }
}

/// What a curation decided. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CurationDecision {
    /// `Reject`.
    Reject,
    /// `KeepShadow`.
    KeepShadow,
    /// `Promote`.
    Promote,
    /// `Merge`.
    Merge,
    /// `Supersede`.
    Supersede,
}

impl From<oath_core::memory::CurationAction> for CurationDecision {
    fn from(value: oath_core::memory::CurationAction) -> Self {
        match value {
            oath_core::memory::CurationAction::Reject => Self::Reject,
            oath_core::memory::CurationAction::KeepShadow => Self::KeepShadow,
            oath_core::memory::CurationAction::Promote => Self::Promote,
            oath_core::memory::CurationAction::Merge => Self::Merge,
            oath_core::memory::CurationAction::Supersede => Self::Supersede,
        }
    }
}

/// Who decided a curation. A deliberate copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryCurator {
    /// `Rules`.
    Rules,
    /// `Model`.
    Model,
}

impl From<oath_core::memory::CuratorKind> for MemoryCurator {
    fn from(value: oath_core::memory::CuratorKind) -> Self {
        match value {
            oath_core::memory::CuratorKind::Rules => Self::Rules,
            oath_core::memory::CuratorKind::Model => Self::Model,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::extension::{
        Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
    };
    use oath_core::ids::ExtensionId;

    fn identity(class: ExtensionClass, version: &str, byte: u8) -> ExtensionIdentity {
        ExtensionIdentity {
            class,
            publisher: "acme".into(),
            name: "github".into(),
            version: version.into(),
            digest: oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![byte; 32],
            )
            .unwrap(),
        }
    }

    fn record(class: ExtensionClass) -> Extension {
        Extension {
            id: ExtensionId::generate(),
            identity: identity(class, "1.0.0", 1),
            source: ExtensionSource::User,
            location: "/home/someone/.config/oath/integrations/github.toml".into(),
            workspace_id: None,
            status: ExtensionStatus::Available,
            session_id: None,
            enabled_digest: None,
            installed_identity: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn request(scope: ResourceScope, extension_id: Option<ExtensionId>) -> ApprovalRequest {
        ApprovalRequest {
            id: ApprovalRequestId::generate(),
            principal_id: PrincipalId::generate(),
            requesting_agent_id: AgentId::generate(),
            task_id: TaskId::generate(),
            operation_id: None,
            capability: "integration.mcp.write".parse().unwrap(),
            resource_scope: scope,
            reason: "create an issue".into(),
            risk: ApprovalRisk::Medium,
            status: oath_core::capability::ApprovalStatus::Pending,
            created_at: Timestamp::UNIX_EPOCH,
            expires_at: None,
            resolved_at: None,
            resolution: None,
            resolved_by: None,
            extension_id,
            resolved_via: None,
            taint: None,
            change: None,
        }
    }

    // A question names what each answer it offers reaches, deny first: the
    // three grants over the resource asked about, for how long each lasts, and
    // the standing rule over the scope the desk makes it with; a secret's value
    // offers once and deny alone, a tainted task's send once, task and deny;
    // `approval.requested`'s frame names the same.
    #[test]
    fn a_questions_reach_names_each_answer_it_offers_and_the_rules_own_scope() {
        let view = oath_core::ids::WorkspaceId::generate();
        let root = oath_core::ids::WorkspaceId::generate();
        let standing = ResourceScope::Workspace { workspace_id: root };
        let asked = request(ResourceScope::Workspace { workspace_id: view }, None);
        let shown = PendingApproval::from_domain(&asked).with_reach(&asked, &standing, None);
        let expected = vec![
            ApprovalReach {
                answer: ApprovalAnswer::Denied,
                lasts: None,
                resource: None,
            },
            ApprovalReach {
                answer: ApprovalAnswer::AllowedOnce,
                lasts: Some(ReachLifetime::Call),
                resource: Some(format!("workspace {view}")),
            },
            ApprovalReach {
                answer: ApprovalAnswer::AllowedTask,
                lasts: Some(ReachLifetime::Task),
                resource: Some(format!("workspace {view}")),
            },
            ApprovalReach {
                answer: ApprovalAnswer::AllowedSession,
                lasts: Some(ReachLifetime::Session),
                resource: Some(format!("workspace {view}")),
            },
            ApprovalReach {
                answer: ApprovalAnswer::AllowedPolicy,
                lasts: Some(ReachLifetime::Standing),
                resource: Some(format!("workspace {root}")),
            },
        ];
        assert_eq!(shown.reach, expected);
        let wire = serde_json::to_value(&shown).unwrap();
        assert_eq!(
            serde_json::from_value::<PendingApproval>(wire).unwrap(),
            shown
        );
        // What each lasts is what the desk mints for it.
        for reach in &expected {
            let minted = ApprovalResolution::from(reach.answer).minted_lifetime();
            assert_eq!(
                reach
                    .lasts
                    .filter(|lasts| *lasts != ReachLifetime::Standing),
                minted.map(|lifetime| match lifetime {
                    oath_core::capability::GrantLifetime::OneUse => ReachLifetime::Call,
                    oath_core::capability::GrantLifetime::Task => ReachLifetime::Task,
                    _ => ReachLifetime::Session,
                })
            );
        }
        let event = oath_core::event::DomainEvent::ApprovalRequested(
            oath_core::event::ApprovalRequested::from(&asked),
        );
        let mut body = crate::event_body(&event).unwrap();
        crate::join_approval_reach(&event, &mut body, &standing);
        assert_eq!(body["reach"], serde_json::to_value(&expected).unwrap());
        let mut reveal = request(ResourceScope::Nothing, None);
        reveal.capability = "secrets.reveal".parse().unwrap();
        let offered: Vec<ApprovalAnswer> = PendingApproval::from_domain(&reveal)
            .with_reach(&reveal, &ResourceScope::Nothing, None)
            .reach
            .iter()
            .map(|reach| reach.answer)
            .collect();
        assert_eq!(
            offered,
            [ApprovalAnswer::Denied, ApprovalAnswer::AllowedOnce]
        );
        let mut tainted = request(ResourceScope::Nothing, None);
        tainted.taint = Some(oath_core::task::TaintKind::PrivateData);
        let event = oath_core::event::DomainEvent::ApprovalRequested(
            oath_core::event::ApprovalRequested::from(&tainted),
        );
        let mut body = crate::event_body(&event).unwrap();
        crate::join_approval_reach(&event, &mut body, &ResourceScope::Nothing);
        let offered: Vec<ApprovalAnswer> =
            serde_json::from_value::<Vec<ApprovalReach>>(body["reach"].clone())
                .unwrap()
                .iter()
                .map(|reach| reach.answer)
                .collect();
        assert_eq!(
            offered,
            [
                ApprovalAnswer::Denied,
                ApprovalAnswer::AllowedOnce,
                ApprovalAnswer::AllowedTask
            ]
        );
        // Any other event's body is left as it is.
        let other =
            oath_core::event::DomainEvent::ApprovalExpired(oath_core::event::ApprovalExpired {
                approval_id: asked.id,
            });
        let mut body = serde_json::json!({});
        crate::join_approval_reach(&other, &mut body, &standing);
        assert!(body.get("reach").is_none());
    }

    // A question names what its call sends, joined by its operation, the text
    // when inline and the artifact with its preview otherwise; a record of
    // another operation, or a question stalling none, names nothing; and a
    // question with no arguments is written as before, without the field, and
    // read back from bytes written before.
    #[test]
    fn a_question_names_what_its_call_sends_and_only_its_own_operations() {
        let operation = oath_core::ids::OperationId::generate();
        let mut asked = request(ResourceScope::Nothing, None);
        asked.operation_id = Some(operation);
        let requested = |operation_id, arguments| oath_core::event::ToolCallRequested {
            operation_id,
            tool_name: "exec".into(),
            arguments,
            place: None,
        };
        let inline = requested(
            operation,
            oath_core::event::ContentRef::inline(r#"{"command":"rm -rf build"}"#).unwrap(),
        );
        let shown = PendingApproval::from_domain(&asked).with_arguments(&asked, Some(&inline));
        assert_eq!(
            shown.arguments,
            Some(ApprovalArguments::Inline {
                text: r#"{"command":"rm -rf build"}"#.into()
            })
        );
        let wire = serde_json::to_value(&shown).unwrap();
        assert_eq!(
            wire["arguments"],
            serde_json::json!({ "text": r#"{"command":"rm -rf build"}"# })
        );
        assert_eq!(
            serde_json::from_value::<PendingApproval>(wire).unwrap(),
            shown
        );

        let artifact = ArtifactId::generate();
        let stored = requested(
            operation,
            oath_core::event::ContentRef::artifact(artifact, "an issue's body, 40 KiB").unwrap(),
        );
        let shown = PendingApproval::from_domain(&asked).with_arguments(&asked, Some(&stored));
        let wire = serde_json::to_value(&shown).unwrap();
        assert_eq!(
            wire["arguments"],
            serde_json::json!({ "artifact_id": artifact, "preview": "an issue's body, 40 KiB" })
        );
        assert_eq!(
            serde_json::from_value::<PendingApproval>(wire).unwrap(),
            shown
        );

        let another = requested(
            oath_core::ids::OperationId::generate(),
            oath_core::event::ContentRef::inline("{}").unwrap(),
        );
        assert_eq!(
            PendingApproval::from_domain(&asked)
                .with_arguments(&asked, Some(&another))
                .arguments,
            None
        );
        let none = request(ResourceScope::Nothing, None);
        let plain = PendingApproval::from_domain(&none).with_arguments(&none, Some(&inline));
        assert_eq!(plain.arguments, None);
        let older = serde_json::to_value(&plain).unwrap();
        assert!(older.get("arguments").is_none(), "{older}");
        assert_eq!(
            serde_json::from_value::<PendingApproval>(older).unwrap(),
            plain
        );
    }

    // `approval.requested`'s frame joins what its call sends by its operation,
    // as the snapshot does, inline or stored; a record of another operation, a
    // question stalling none and every other event's body are left as they are.
    #[test]
    fn a_questions_frame_names_what_its_call_sends_and_only_its_own_operations() {
        let operation = oath_core::ids::OperationId::generate();
        let mut asked = request(ResourceScope::Nothing, None);
        asked.operation_id = Some(operation);
        let event = oath_core::event::DomainEvent::ApprovalRequested(
            oath_core::event::ApprovalRequested::from(&asked),
        );
        let requested = |operation_id, arguments| oath_core::event::ToolCallRequested {
            operation_id,
            tool_name: "exec".into(),
            arguments,
            place: None,
        };
        let inline = requested(
            operation,
            oath_core::event::ContentRef::inline(r#"{"argv":["ls"]}"#).unwrap(),
        );
        let mut body = crate::event_body(&event).unwrap();
        crate::join_approval_arguments(&event, &mut body, Some(&inline));
        assert_eq!(
            body["arguments"],
            serde_json::json!({ "text": r#"{"argv":["ls"]}"# })
        );
        let artifact = ArtifactId::generate();
        let stored = requested(
            operation,
            oath_core::event::ContentRef::artifact(artifact, "a preview").unwrap(),
        );
        let mut body = crate::event_body(&event).unwrap();
        crate::join_approval_arguments(&event, &mut body, Some(&stored));
        assert_eq!(
            body["arguments"],
            serde_json::json!({ "artifact_id": artifact, "preview": "a preview" })
        );
        let another = requested(
            oath_core::ids::OperationId::generate(),
            oath_core::event::ContentRef::inline("{}").unwrap(),
        );
        let mut body = crate::event_body(&event).unwrap();
        crate::join_approval_arguments(&event, &mut body, Some(&another));
        assert!(body.get("arguments").is_none(), "{body}");
        let none = request(ResourceScope::Nothing, None);
        let unstalled = oath_core::event::DomainEvent::ApprovalRequested(
            oath_core::event::ApprovalRequested::from(&none),
        );
        let mut body = crate::event_body(&unstalled).unwrap();
        crate::join_approval_arguments(&unstalled, &mut body, Some(&inline));
        assert!(body.get("arguments").is_none(), "{body}");
        let other = oath_core::event::DomainEvent::ToolCallRequested(inline.clone());
        let mut body = crate::event_body(&other).unwrap();
        let before = body.clone();
        crate::join_approval_arguments(&other, &mut body, Some(&inline));
        assert_eq!(body, before);
    }

    // A question's resource shows every character no person can see as its
    // escape: a bidirectional override, a zero-width space and a tag character
    // in a path, a resource's URI and a tool's name.
    #[test]
    fn a_questions_resource_shows_hidden_characters_as_their_escapes() {
        let workspace = oath_core::ids::WorkspaceId::generate();
        let hidden = "a\u{202E}b\u{200B}c\u{E0041}";
        let path = describe_resource(
            &ResourceScope::workspace_path(workspace, &format!(".vscode/{hidden}")).unwrap(),
            None,
        );
        assert!(
            path.contains(".vscode/a\\u{202E}b\\u{200B}c\\u{E0041}"),
            "{path}"
        );
        for item in [
            IntegrationItem::Tool(format!("close{hidden}")),
            IntegrationItem::Resource(format!("tracker://{hidden}")),
            IntegrationItem::Prompt(format!("triage{hidden}")),
        ] {
            let shown = describe_resource(
                &ResourceScope::Integration {
                    integration_id: oath_core::ids::ExtensionId::generate(),
                    item: Some(item),
                },
                None,
            );
            assert!(shown.contains("a\\u{202E}b\\u{200B}c\\u{E0041}"), "{shown}");
            assert!(!shown.chars().any(oath_core::text::is_revealed), "{shown}");
        }
    }

    // A question over scopes names what it would approve, the destinations, the
    // binding, the protected path, and never "another resource"; a path cannot
    // break the line it is shown on.
    #[test]
    fn a_question_over_a_processs_scopes_names_its_destinations_binding_and_path() {
        let shown = |scope: ResourceScope| PendingApproval::from_domain(&request(scope, None));
        let network = shown(ResourceScope::Network {
            destinations: vec![
                "crates.io:443".parse().unwrap(),
                "*.github.com:443".parse().unwrap(),
            ],
        });
        assert_eq!(
            network.resource,
            "destinations crates.io:443, *.github.com:443"
        );
        let one = shown(ResourceScope::Network {
            destinations: vec!["evil.example.com:443".parse().unwrap()],
        });
        assert_eq!(one.resource, "destination evil.example.com:443");
        let binding = oath_core::ids::CredentialBindingId::generate();
        assert_eq!(
            shown(ResourceScope::Credential {
                binding_id: binding
            })
            .resource,
            format!("credential binding {binding}")
        );
        let workspace = oath_core::ids::WorkspaceId::generate();
        let path =
            shown(ResourceScope::workspace_path(workspace, "sub/.git/hooks/pre-commit").unwrap());
        assert_eq!(
            path.resource,
            format!("sub/.git/hooks/pre-commit in workspace {workspace}")
        );
        let forged = shown(
            ResourceScope::workspace_path(workspace, "a\napproval  apr_1 filesystem.read").unwrap(),
        );
        assert!(!forged.resource.contains('\n'), "{}", forged.resource);
        assert!(
            forged.resource.starts_with("a\\napproval"),
            "{}",
            forged.resource
        );
        for described in [network, one, path, forged] {
            assert!(!described.resource.contains("another resource"));
        }
    }

    // A question an MCP tool's call raised names the integration and its tool,
    // and carries the integration's identity, never where it is on the host;
    // without its record it still names the integration, by id, and not
    // "another resource".
    #[test]
    fn an_integrations_question_names_it_its_tool_and_its_identity() {
        let github = record(ExtensionClass::ExternalIntegration);
        let asked = request(
            ResourceScope::integration_item(
                github.id,
                oath_core::capability::IntegrationItem::Tool("create_issue".into()),
            ),
            Some(github.id),
        );
        let shown = PendingApproval::from_domain_with(&asked, Some(&github));
        assert_eq!(shown.resource, "tool create_issue of integration github");
        let extension = shown.extension.as_ref().unwrap();
        assert_eq!(extension.extension_id, github.id);
        assert_eq!(extension.class, ExtensionKind::ExternalIntegration);
        assert_eq!(
            (
                extension.publisher.as_str(),
                extension.name.as_str(),
                extension.version.as_str()
            ),
            ("acme", "github", "1.0.0")
        );
        assert_eq!(extension.digest, github.identity.digest.to_string());
        let wire = serde_json::to_string(&shown).unwrap();
        assert!(!wire.contains("/home/someone"), "{wire}");

        let unread = PendingApproval::from_domain(&asked);
        assert_eq!(
            unread.resource,
            format!("tool create_issue of integration {}", github.id)
        );
        assert!(unread.extension.is_none());
        let whole = request(ResourceScope::integration(github.id), Some(github.id));
        assert_eq!(
            PendingApproval::from_domain_with(&whole, Some(&github)).resource,
            "integration github"
        );
        // A resource's or a prompt's question names it as what it is, a
        // server's words kept to one line.
        let read = request(
            ResourceScope::integration_item(
                github.id,
                IntegrationItem::Resource("file:///a\napproval granted".into()),
            ),
            Some(github.id),
        );
        let shown = PendingApproval::from_domain_with(&read, Some(&github)).resource;
        assert!(
            shown.starts_with("resource file:///a\\napproval"),
            "{shown}"
        );
        assert!(shown.ends_with("of integration github") && !shown.contains('\n'));
        let prompt = request(
            ResourceScope::integration_item(github.id, IntegrationItem::Prompt("triage".into())),
            Some(github.id),
        );
        assert_eq!(
            PendingApproval::from_domain_with(&prompt, Some(&github)).resource,
            "prompt triage of integration github"
        );
    }

    // An executable skill's question names the version installed, which is what
    // runs; a record that is not the request's extension is never named, and a
    // request with no extension names none.
    #[test]
    fn a_skills_question_names_its_installed_version_and_only_its_own_record() {
        let mut skill = record(ExtensionClass::ExecutableSkill);
        skill.installed_identity = Some(identity(ExtensionClass::ExecutableSkill, "1.3.0", 2));
        let asked = request(
            ResourceScope::Task {
                task_id: TaskId::generate(),
            },
            Some(skill.id),
        );
        let extension = PendingApproval::from_domain_with(&asked, Some(&skill))
            .extension
            .unwrap();
        assert_eq!(extension.class, ExtensionKind::ExecutableSkill);
        assert_eq!(extension.version, "1.3.0");
        assert_eq!(
            extension.digest,
            skill
                .installed_identity
                .as_ref()
                .unwrap()
                .digest
                .to_string()
        );

        let other = record(ExtensionClass::ExecutableSkill);
        assert!(
            PendingApproval::from_domain_with(&asked, Some(&other))
                .extension
                .is_none()
        );
        let unasked = request(ResourceScope::Nothing, None);
        let shown = PendingApproval::from_domain_with(&unasked, Some(&skill));
        assert!(shown.extension.is_none());
        assert!(!serde_json::to_string(&shown).unwrap().contains("extension"));
    }

    // Every value of the fragment vocabularies the domain lists has a wire
    // value, so one added there fails here until the protocol maps it.
    #[test]
    fn every_domain_value_has_a_wire_value() {
        for kind in oath_core::context::FragmentKind::ALL {
            ContextFragmentKind::try_from(*kind).unwrap();
        }
        for role in oath_core::context::SemanticRole::ALL {
            ContextRole::try_from(*role).unwrap();
        }
        for fidelity in oath_core::context::Fidelity::ALL {
            ContextFidelity::try_from(*fidelity).unwrap();
        }
        // These two are exhaustive across crates, so their conversion is a
        // `From` the compiler checks; converting each is enough.
        for authority in oath_core::context::ContextAuthority::ALL {
            let _: ContextStanding = (*authority).into();
        }
        for priority in oath_core::context::ContextPriority::ALL {
            let _: ContextClass = (*priority).into();
        }
    }

    // Each standing and role reaches the wire as the domain spells it, the
    // person's constraints' among them, so a client never reads one fragment's
    // standing as another's.
    #[test]
    fn each_standing_and_role_crosses_the_wire_as_the_domain_spells_it() {
        for authority in oath_core::context::ContextAuthority::ALL {
            assert_eq!(
                serde_json::to_value(ContextStanding::from(*authority)).unwrap(),
                serde_json::to_value(authority).unwrap()
            );
        }
        for role in oath_core::context::SemanticRole::ALL {
            assert_eq!(
                serde_json::to_value(ContextRole::try_from(*role).unwrap()).unwrap(),
                serde_json::to_value(role).unwrap()
            );
        }
    }

    // A pin on the wire is the domain's, both ways, and a provider is named in
    // the domain by its configuration name.
    #[test]
    fn a_route_pin_crosses_the_wire_and_back_unchanged() {
        use oath_core::inference::ProviderKind;
        use oath_core::session::{RoutePin, RoutePinKind};
        for kind in [
            ProviderKind::Anthropic,
            ProviderKind::Openai,
            ProviderKind::OpenaiCompatible,
            ProviderKind::Scripted,
        ] {
            assert_eq!(ProviderKind::from(RouteProvider::from(kind)), kind);
        }
        let by = PrincipalId::generate();
        for (kind, target, wire) in [
            (
                RoutePinKind::Model,
                "sonnet",
                serde_json::json!({"kind": "MODEL", "name": "sonnet"}),
            ),
            (
                RoutePinKind::Provider,
                "openai_compatible",
                serde_json::json!({"kind": "PROVIDER", "provider": "OPENAI_COMPATIBLE"}),
            ),
        ] {
            let pin = RoutePin {
                kind,
                target: target.to_owned(),
                principal_id: by,
                set_at: Timestamp::UNIX_EPOCH,
            };
            let shown = RoutePinSummary::from_domain(&pin).unwrap();
            assert_eq!(serde_json::to_value(&shown.target).unwrap(), wire);
            assert_eq!(shown.target.to_domain(), (kind, target.to_owned()));
            assert_eq!(shown.set_by, by);
        }
        let unknown = RoutePin {
            kind: RoutePinKind::Provider,
            target: "gemini".to_owned(),
            principal_id: by,
            set_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(RoutePinSummary::from_domain(&unknown), None);
    }

    use oath_core::session::SessionLifecycle;

    fn domain_session() -> Session {
        Session {
            title: None,
            archived_from: None,
            id: SessionId::generate(),
            principal_id: PrincipalId::generate(),
            root_agent_id: Some(AgentId::generate()),
            status: oath_core::session::SessionStatus::Active,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: None,
            fork_cursor: None,
            current_task_id: None,
            active_worker_id: Some(oath_core::ids::WorkerId::generate()),
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            version: 7,
            route_pin: None,
            reasoning: None,
            speed: None,
        }
    }

    #[test]
    fn the_wire_form_drops_host_internals() {
        // A DTO is a projection, not a re-serialization. If this ever starts
        // carrying `version` or `active_worker_id`, a client has been handed a
        // host implementation detail to reason about.
        let json = serde_json::to_value(SessionSummary::from_domain(&domain_session())).unwrap();
        let object = json.as_object().unwrap();
        assert!(!object.contains_key("version"));
        assert!(!object.contains_key("active_worker_id"));
        assert!(!object.contains_key("lifecycle"));
        assert!(object.contains_key("session_id"));
    }

    #[test]
    fn the_dto_and_the_domain_type_are_different_types() {
        // Restating the compile-time boundary, so that "just derive Serialize on
        // the domain struct" fails review rather than silently working.
        fn takes_dto(_: SessionSummary) {}
        takes_dto(SessionSummary::from_domain(&domain_session()));
    }

    #[test]
    fn the_wire_status_vocabularies_are_pinned() {
        // The `From` impls make a new domain variant a compile error; these
        // assertions make a renamed *wire* value a test failure. Together they
        // stop a domain change reaching the public contract unnoticed.
        let session_states: Vec<String> = [
            SessionState::Created,
            SessionState::Active,
            SessionState::Paused,
            SessionState::Completed,
            SessionState::Failed,
            SessionState::Cancelled,
            SessionState::Archived,
        ]
        .iter()
        .map(|s| {
            serde_json::to_value(s)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
        assert_eq!(
            session_states,
            [
                "CREATED",
                "ACTIVE",
                "PAUSED",
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                "ARCHIVED"
            ]
        );

        let task_states: Vec<String> = [
            TaskState::Created,
            TaskState::Queued,
            TaskState::Assigned,
            TaskState::Running,
            TaskState::Waiting,
            TaskState::Blocked,
            TaskState::Completed,
            TaskState::Failed,
            TaskState::Cancelled,
        ]
        .iter()
        .map(|s| {
            serde_json::to_value(s)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
        assert_eq!(
            task_states,
            [
                "CREATED",
                "QUEUED",
                "ASSIGNED",
                "RUNNING",
                "WAITING",
                "BLOCKED",
                "COMPLETED",
                "FAILED",
                "CANCELLED"
            ]
        );
    }

    #[test]
    fn a_snapshot_always_carries_a_cursor() {
        // Session doc: attach returns a snapshot *and* a replay position.
        let snapshot = SessionSnapshot {
            session: SessionSummary::from_domain(&domain_session()),
            root_task: None,
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: UsageSummary::default(),
            pending_approvals: Vec::new(),
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: EventCursor::BEGINNING,
            speed: None,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert!(json.get("cursor").is_some());
        assert_eq!(
            serde_json::from_value::<SessionSnapshot>(json).unwrap(),
            snapshot
        );
    }

    // A snapshot's `continued_in` is additive, absent for a session no restore
    // archived and from what a host that predates restores sent, and present
    // only when a restore continued the session elsewhere.
    #[test]
    fn a_snapshot_names_the_session_that_continues_it_only_when_one_does() {
        let mut snapshot = SessionSnapshot {
            session: SessionSummary::from_domain(&domain_session()),
            root_task: None,
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: UsageSummary::default(),
            pending_approvals: Vec::new(),
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: EventCursor::BEGINNING,
            speed: None,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert!(json.get("continued_in").is_none(), "absent when none");
        assert_eq!(
            serde_json::from_value::<SessionSnapshot>(json).unwrap(),
            snapshot
        );
        let fork = SessionId::generate();
        snapshot.continued_in = Some(fork);
        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(json["continued_in"], fork.to_string());
        assert_eq!(
            serde_json::from_value::<SessionSnapshot>(json).unwrap(),
            snapshot
        );
    }

    // The shell and an editor name a turn by its identity or its position, and
    // undo with none named the newest turn no restore undid; a redo with none
    // named redoes the newest completed undo the session continues, and never
    // one already redone or one still open.
    #[test]
    fn a_listing_names_the_turn_an_undo_takes_and_the_undo_a_redo_takes() {
        let (session, other) = (SessionId::generate(), SessionId::generate());
        let restore = oath_core::ids::RestoreId::generate;
        let turn = |position: u32, undone_by: Option<oath_core::ids::RestoreId>| RestorableTurn {
            turn_id: TurnId::generate(),
            session_id: session,
            position,
            began_at: Timestamp::UNIX_EPOCH,
            first_line: String::new(),
            coverage: RestoreCoverage::Whole,
            changed: std::collections::BTreeMap::new(),
            reached_beyond: 0,
            undone_by,
            expired: false,
        };
        let summary = |target: UndoTarget, status: RestoreState, continued_in| RestoreSummary {
            restore_id: restore(),
            target,
            status,
            continued_in,
        };
        let (newest, older) = (turn(2, Some(restore())), turn(1, None));
        let mut listing = RestorePointListing {
            enabled: true,
            turns: vec![newest.clone(), older.clone()],
            unlisted_turns: 0,
            restores: Vec::new(),
            unlisted_restores: 0,
            continued_in: None,
            continuation_deleted: None,
            left_out: Vec::new(),
            reaches_back_to: Some(1),
        };
        assert_eq!(
            listing.latest_turn().map(|t| t.turn_id),
            Some(older.turn_id)
        );
        assert_eq!(listing.turn_named("#2"), Some(newest.turn_id));
        assert_eq!(listing.turn_named(" 1 "), Some(older.turn_id));
        assert_eq!(listing.turn_named("3"), None, "no such position");
        assert_eq!(listing.turn_named("the first"), None);
        let unlisted = TurnId::generate();
        assert_eq!(
            listing.turn_named(&unlisted.to_string()),
            Some(unlisted),
            "an identity is the host's to judge"
        );

        let open = summary(
            UndoTarget::Turn(older.turn_id),
            RestoreState::Open,
            Some(session),
        );
        let elsewhere = summary(
            UndoTarget::Turn(older.turn_id),
            RestoreState::Completed,
            Some(other),
        );
        let undone = summary(
            UndoTarget::Turn(older.turn_id),
            RestoreState::Completed,
            Some(session),
        );
        listing.restores = vec![open, elsewhere.clone(), undone.clone()];
        assert_eq!(listing.latest_undo(session), Some(undone.restore_id));
        // A redo not completed puts nothing back.
        listing.restores.insert(
            0,
            summary(
                UndoTarget::Restore(undone.restore_id),
                RestoreState::RolledBack,
                None,
            ),
        );
        assert_eq!(listing.latest_undo(session), Some(undone.restore_id));
        let redo = summary(
            UndoTarget::Restore(undone.restore_id),
            RestoreState::Completed,
            Some(other),
        );
        listing.restores.insert(0, redo);
        assert_eq!(listing.latest_undo(session), None, "redone already");
        assert_eq!(
            listing.latest_undo(other),
            Some(elsewhere.restore_id),
            "a redo is never itself redone"
        );
    }

    // Each restore vocabulary that crosses the boundary is the domain's
    // converted member for member, spelled as the domain spells it.
    #[test]
    fn each_usage_readiness_wire_vocabulary_converts_the_domains_member_for_member() {
        // Each crosses as the protocol's own, spelled as the domain spells it,
        // every member converted.
        fn same<D: Serialize + Copy, W: Serialize + From<D>>(domain: &[D]) {
            for member in domain {
                assert_eq!(
                    serde_json::to_value(W::from(*member)).unwrap(),
                    serde_json::to_value(member).unwrap()
                );
            }
        }
        same::<_, ProviderErrorClass>(oath_core::inference::RetryReason::all());
        same::<_, Priced>(oath_core::session::Priced::all());
        same::<_, ContinuationHeldReason>(oath_core::session::ContinuationHeldReason::all());
        assert_eq!(oath_core::inference::RetryReason::all().len(), 18);
        // A grant's lifetime, every member.
        use oath_core::capability::GrantLifetime as L;
        for lifetime in [
            L::OneUse,
            L::Operation,
            L::Turn,
            L::Task,
            L::Session,
            L::TimeLease,
            L::PersistentPolicyDerived,
        ] {
            assert_eq!(
                serde_json::to_value(GrantLasts::try_from(lifetime).unwrap()).unwrap(),
                serde_json::to_value(lifetime).unwrap()
            );
        }
    }

    // A session's objective and why it could not be read, and what each answer
    // to a question reaches, are additive: absent where nothing fills them, so
    // a frame of an older host reads as it did, and a denial reaches nothing.
    #[test]
    fn a_summarys_objective_and_a_questions_reach_are_absent_until_filled() {
        let summary = SessionSummary {
            title: None,
            session_id: SessionId::generate(),
            principal_id: PrincipalId::generate(),
            status: SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            workspace: None,
            objective: None,
            unreadable: None,
            held: None,
        };
        let wire = serde_json::to_value(&summary).unwrap();
        assert!(wire.get("objective").is_none() && wire.get("unreadable").is_none());
        let named = SessionSummary {
            objective: Some("fix the parser".into()),
            unreadable: Some("its records do not decode".into()),
            ..summary
        };
        let wire = serde_json::to_value(&named).unwrap();
        assert_eq!(wire["objective"], "fix the parser");
        assert_eq!(
            serde_json::from_value::<SessionSummary>(wire).unwrap(),
            named
        );

        assert_eq!(ReachLifetime::of(ApprovalAnswer::Denied), None);
        for (answer, lasts, spelled) in [
            (ApprovalAnswer::AllowedOnce, ReachLifetime::Call, "CALL"),
            (ApprovalAnswer::AllowedTask, ReachLifetime::Task, "TASK"),
            (
                ApprovalAnswer::AllowedSession,
                ReachLifetime::Session,
                "SESSION",
            ),
            (
                ApprovalAnswer::AllowedPolicy,
                ReachLifetime::Standing,
                "STANDING",
            ),
        ] {
            assert_eq!(ReachLifetime::of(answer), Some(lasts));
            assert_eq!(serde_json::to_value(lasts).unwrap(), spelled);
        }
        let reach = ApprovalReach {
            answer: ApprovalAnswer::Denied,
            lasts: None,
            resource: None,
        };
        assert_eq!(
            serde_json::to_value(&reach).unwrap(),
            serde_json::json!({ "answer": "DENIED" })
        );
    }

    #[test]
    fn each_restore_wire_vocabulary_converts_the_domains_member_for_member() {
        fn same<D: Serialize + Copy, W: Serialize + From<D>>(domain: &[D]) {
            for member in domain {
                assert_eq!(
                    serde_json::to_value(W::from(*member)).unwrap(),
                    serde_json::to_value(member).unwrap()
                );
            }
        }
        use oath_core::restore as r;
        same::<_, RestoreCoverage>(r::RestoreCoverage::all());
        same::<_, RestoreWriter>(r::ChangeWriter::all());
        same::<_, RestoreDisposition>(r::RestoreDisposition::all());
        same::<_, RestoreState>(r::RestoreJournalStatus::all());
        same::<_, RestoreEntryKind>(r::EntryKind::all());
        same::<_, NotKeptReason>(r::NotKept::all());
        let turn = TurnId::generate();
        let restore = oath_core::ids::RestoreId::generate();
        for (domain, key) in [
            (r::RestoreTarget::Turn { turn_id: turn }, "turn"),
            (r::RestoreTarget::Before { turn_id: turn }, "before"),
            (
                r::RestoreTarget::Restore {
                    restore_id: restore,
                },
                "restore",
            ),
        ] {
            let wire = UndoTarget::from(domain);
            assert!(serde_json::to_value(wire).unwrap().get(key).is_some());
            assert_eq!(r::RestoreTarget::from(wire), domain);
        }
    }

    // `session.undo`'s preview lists a plan's entries until they reach 768 KiB
    // of the answer and counts the rest, each disposition counted over every
    // path, listed or not; the digest names them all; what a person is shown of
    // an entry is never a file's identity on disk; and the answer, listed to
    // its bound, fits one frame.
    #[test]
    fn a_plan_past_its_listing_bound_lists_to_the_bound_and_counts_all() {
        use oath_core::restore as r;
        let entry = |at: usize| r::PlanEntry {
            // Of two sizes, so a short entry past the bound would fit
            // where a long one did not.
            path: format!(
                "dir/{at:06}-{}",
                "x".repeat(if at.is_multiple_of(3) { 400 } else { 10 })
            ),
            disposition: if at.is_multiple_of(2) {
                r::RestoreDisposition::Restore
            } else {
                r::RestoreDisposition::ChangedSince
            },
            writer: None,
            now: Some(r::EntryState {
                kind: r::EntryKind::File,
                mode: Some(0o644),
                size: Some(1),
                digest: Some(
                    oath_core::artifact::ContentDigest::new(
                        oath_core::artifact::DigestAlgorithm::Blake3,
                        vec![7; 32],
                    )
                    .unwrap(),
                ),
                link_target: None,
                identity: Some(r::FileIdentity {
                    device: 1,
                    inode: 2,
                    size: 1,
                    modified_nanos: 3,
                    changed_nanos: 4,
                }),
                not_kept: None,
            }),
            becomes: None,
            not_kept: None,
            instruction: false,
            note: None,
        };
        let total = 6_000;
        let plan = r::RestorePlan {
            session_id: SessionId::generate(),
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            target: r::RestoreTarget::Turn {
                turn_id: TurnId::generate(),
            },
            point_ids: Vec::new(),
            checkpoint_id: None,
            forks_from: None,
            returns_before: None,
            names: r::PlanNames::default(),
            entries: (0..total).map(entry).collect(),
            cannot_undo: Vec::new(),
            cannot_undo_unnamed: 0,
            ending: Vec::new(),
            processes: Vec::new(),
            overlapped: Vec::new(),
            filesystem: None,
            may_be_refused: false,
            notes: Vec::new(),
            diff: None,
            diff_omitted: 0,
            digest: oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![9; 32],
            )
            .unwrap(),
        };
        let shown = RestorePlan::from(&plan);
        let listed = shown.entries.len();
        assert!(listed > 0 && listed < total, "{listed}");
        assert!(
            shown
                .entries
                .iter()
                .zip(&plan.entries)
                .all(|(shown, entry)| shown.path == entry.path),
            "listed in order, a prefix: none past the bound listed"
        );
        assert_eq!(listed as u64 + shown.unlisted, total as u64);
        let bytes: usize = shown
            .entries
            .iter()
            .map(|e| serde_json::to_vec(e).unwrap().len() + 1)
            .sum();
        assert!(bytes <= MAX_PLAN_ENTRY_BYTES, "{bytes}");
        let next = serde_json::to_vec(&RestorePlanEntry::from(&plan.entries[listed]))
            .unwrap()
            .len();
        assert!(
            bytes + next + 1 > MAX_PLAN_ENTRY_BYTES,
            "listed to the bound"
        );
        assert_eq!(
            shown.counts,
            std::collections::BTreeMap::from([
                (RestoreDisposition::Restore, 3_000),
                (RestoreDisposition::ChangedSince, 3_000)
            ])
        );
        assert_eq!(shown.digest, plan.digest.to_string());
        let answer = serde_json::to_vec(&shown).unwrap();
        assert!(
            answer.len() < crate::transport::MAX_FRAME_BYTES,
            "{}",
            answer.len()
        );
        let text = String::from_utf8(answer).unwrap();
        assert!(
            !text.contains("inode") && !text.contains("identity"),
            "never an identity"
        );
    }

    #[test]
    fn a_snapshot_written_before_processes_and_questions_still_reads() {
        // The two lists are additive, absent from what an older host sends.
        let snapshot = SessionSnapshot {
            session: SessionSummary::from_domain(&domain_session()),
            root_task: None,
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: UsageSummary::default(),
            pending_approvals: Vec::new(),
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: EventCursor::BEGINNING,
            speed: None,
        };
        let mut json = serde_json::to_value(&snapshot).unwrap();
        let object = json.as_object_mut().unwrap();
        object.remove("processes");
        object.remove("pending_questions");
        assert_eq!(
            serde_json::from_value::<SessionSnapshot>(json).unwrap(),
            snapshot
        );
    }

    #[test]
    fn an_unaccepted_instruction_file_is_additive_and_names_no_text() {
        // The list is absent when empty and from an older host's snapshot; an
        // entry names the folder, the path, the digest and the read alone,
        // never the file's text.
        let snapshot = SessionSnapshot {
            session: SessionSummary::from_domain(&domain_session()),
            root_task: None,
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: UsageSummary::default(),
            pending_approvals: Vec::new(),
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: EventCursor::BEGINNING,
            speed: None,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert!(json.get("unaccepted_instructions").is_none());
        let file = UnacceptedInstruction {
            folder: "/home/user/project".into(),
            path: "docs/AGENTS.md".into(),
            digest: "blake3:abc".into(),
            read_at: Timestamp::UNIX_EPOCH,
            invisible: Vec::new(),
        };
        let json = serde_json::to_value(&file).unwrap();
        let mut fields: Vec<&String> = json.as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(fields, ["digest", "folder", "path", "read_at"]);
        assert_eq!(
            serde_json::from_value::<UnacceptedInstruction>(json).unwrap(),
            file
        );
    }

    #[test]
    fn a_pending_sign_in_is_additive_and_names_no_token() {
        // The list is absent when empty and from an older host's snapshot; an
        // entry names the integration, its server and the waiting call alone.
        let pending = PendingSignIn {
            integration_id: oath_core::ids::ExtensionId::generate(),
            integration: "tracker".into(),
            url: Some("https://mcp.example.com/mcp".into()),
            issuer: None,
            scopes: vec!["issues:read".into()],
            operation_id: oath_core::ids::OperationId::generate(),
            tool: "mcp.tracker.get_issue".into(),
            agent_id: AgentId::generate(),
            turn_id: TurnId::generate(),
            requested_at: Timestamp::UNIX_EPOCH,
            from_code: false,
        };
        let json = serde_json::to_value(&pending).unwrap();
        assert!(json.get("issuer").is_none());
        // A model's call says nothing of code.
        assert!(json.get("from_code").is_none());
        let mut fields: Vec<&String> = json.as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "agent_id",
                "integration",
                "integration_id",
                "operation_id",
                "requested_at",
                "scopes",
                "tool",
                "turn_id",
                "url"
            ]
        );
        assert_eq!(
            serde_json::from_value::<PendingSignIn>(json).unwrap(),
            pending
        );
        let from_code = PendingSignIn {
            from_code: true,
            ..pending
        };
        let json = serde_json::to_value(&from_code).unwrap();
        assert_eq!(json["from_code"], true);
        assert_eq!(
            serde_json::from_value::<PendingSignIn>(json).unwrap(),
            from_code
        );
    }

    // A task's taints are additive on its summary, absent when none and from an
    // older host's; a question asked for a taint names it with its source,
    // never a record of another task or kind, and is offered once, for its
    // task, or no; and a taint names no operation for a prompt.
    #[test]
    fn a_taint_is_shown_on_its_task_and_its_question_and_is_additive() {
        let task = Task {
            id: TaskId::generate(),
            session_id: oath_core::ids::SessionId::generate(),
            parent_task_id: None,
            assigned_agent_id: None,
            objective: "triage".into(),
            deliverable: None,
            success_criteria: Vec::new(),
            initial_constraints: Vec::new(),
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: Timestamp::UNIX_EPOCH,
            amended_at: None,
            continues_task_id: None,
            forked_from_task_id: None,
        };
        let state = DomainTaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let clean = TaskSummary::from_domain(&task, &state);
        let json = serde_json::to_value(&clean).unwrap();
        assert!(json.get("taints").is_none(), "absent when none");
        assert_eq!(serde_json::from_value::<TaskSummary>(json).unwrap(), clean);

        let notes = oath_core::ids::ExtensionId::generate();
        let taint = oath_core::task::TaskTaint {
            task_id: task.id,
            kind: oath_core::task::TaintKind::PrivateData,
            source: oath_core::task::TaintSource::Integration(notes),
            operation_id: None,
            from_task_id: None,
            tainted_at: Timestamp::UNIX_EPOCH,
        };
        let shown = TaskTaintSummary::from_domain(&taint, None);
        let wire = serde_json::to_value(&shown).unwrap();
        assert_eq!(wire["kind"], "PRIVATE_DATA");
        assert!(wire.get("operation_id").is_none(), "a prompt names none");
        assert!(wire.get("integration").is_none(), "no record, no name");
        let tainted = clean.clone().with_taints(vec![shown.clone()]);
        assert_eq!(serde_json::to_value(&tainted).unwrap()["taints"][0], wire);

        let mut asked = request(ResourceScope::integration(notes), None);
        asked.task_id = task.id;
        let plain = PendingApproval::from_domain(&asked).with_taint(&asked, Some(&taint), None);
        assert_eq!(
            plain.taint, None,
            "a question not asked for a taint names none"
        );
        assert!(plain.offers(ApprovalAnswer::AllowedSession));
        asked.taint = Some(oath_core::task::TaintKind::PrivateData);
        let pending = PendingApproval::from_domain(&asked).with_taint(&asked, Some(&taint), None);
        assert_eq!(pending.taint, Some(shown));
        for (answer, offered) in [
            (ApprovalAnswer::AllowedOnce, true),
            (ApprovalAnswer::AllowedTask, true),
            (ApprovalAnswer::AllowedSession, false),
            (ApprovalAnswer::AllowedPolicy, false),
            (ApprovalAnswer::Denied, true),
        ] {
            assert_eq!(pending.offers(answer), offered, "{answer:?}");
        }
        let elsewhere = oath_core::task::TaskTaint {
            task_id: TaskId::generate(),
            ..taint
        };
        assert_eq!(
            PendingApproval::from_domain(&asked)
                .with_taint(&asked, Some(&elsewhere), None)
                .taint,
            None,
            "another task's record is never named"
        );
        let json = serde_json::to_value(&pending).unwrap();
        assert_eq!(
            serde_json::from_value::<PendingApproval>(json).unwrap(),
            pending
        );
    }

    #[test]
    fn a_running_process_is_shown_without_its_command_or_sandbox() {
        // Identity, agent, call, class and start, and never what it runs.
        let process = oath_core::process::Process {
            by_person: false,
            applied_syscall_filter: None,
            limit_reached: None,
            id: oath_core::ids::ProcessId::generate(),
            owner_agent_id: Some(AgentId::generate()),
            task_id: Some(TaskId::generate()),
            workspace_id: Some(oath_core::ids::WorkspaceId::generate()),
            plugin_instance_id: None,
            sandbox_id: oath_core::ids::SandboxId::generate(),
            operation_id: Some(oath_core::ids::OperationId::generate()),
            command: oath_core::process::CommandLine {
                program: "server".into(),
                args: vec!["--token=secret".into()],
            },
            lifecycle_class: oath_core::process::ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: oath_core::process::ProcessStatus::Running,
            started_at: Timestamp::UNIX_EPOCH,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
        };
        let shown = RunningProcess::from_domain(&process).unwrap();
        let json = serde_json::to_string(&shown).unwrap();
        for withheld in [
            "server",
            "secret",
            "sandbox",
            &process.sandbox_id.to_string(),
        ] {
            assert!(
                !json.contains(withheld),
                "{withheld} reached the wire: {json}"
            );
        }
        assert!(json.contains("\"ATTACHED\""));
        let plugins = oath_core::process::Process {
            owner_agent_id: None,
            ..process
        };
        assert!(RunningProcess::from_domain(&plugins).is_none());
    }

    #[test]
    fn an_artifact_travels_as_a_reference_and_a_preview() {
        let summary = ArtifactSummary {
            artifact_id: ArtifactId::generate(),
            mime_type: "text/plain".into(),
            size: 4_000_000,
            preview: "4 MB of build output".into(),
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.len() < 500, "a reference must not smuggle the content");
    }
}

// ─── Wire vocabularies for durable events ───────────────────────────────────
//
// "Any domain vocabulary that crosses this boundary is a **wire vocabulary,
// converted from the domain one.** It is not the domain enum itself." The three
// types above do that for the response path. These do it for the event path,
// which previously reached the wire as string literals chosen inside
// `crate::event_body` — a second, independent spelling of the same concepts, in
// no schema and checked by nothing.
//
// `TaskState` above is deliberately reused rather than copied again: a client
// must not be shown one vocabulary for a task in a snapshot and another for the
// same task in an event.
//
// Every `From` below is exhaustive, so a domain variant added later is a compile
// error and someone decides what clients see.

/// Why a model invocation stopped, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FinishReason {
    /// The model finished on its own.
    Stop,
    /// The output limit was reached.
    Length,
    /// The model asked for a tool.
    ToolCall,
    /// The model declined.
    Refusal,
    /// A provider content filter intervened.
    ContentFilter,
    /// The call was cancelled.
    Cancelled,
    /// The call failed.
    Error,
    /// The provider gave no reason this protocol recognises.
    Unknown,
}

impl From<oath_core::inference::FinishReason> for FinishReason {
    fn from(reason: oath_core::inference::FinishReason) -> Self {
        use oath_core::inference::FinishReason as F;
        match reason {
            F::Stop => Self::Stop,
            F::Length => Self::Length,
            F::ToolCall => Self::ToolCall,
            F::Refusal => Self::Refusal,
            F::ContentFilter => Self::ContentFilter,
            F::Cancelled => Self::Cancelled,
            F::Error => Self::Error,
            F::Unknown => Self::Unknown,
        }
    }
}

/// How an operation ended, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`]. `UNKNOWN` is a
/// value in its own right and not an absence: an ambiguous outcome
/// distinguishable from a failed one, and a client that rendered them alike
/// would be telling a person something did not happen when nobody knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationState {
    /// Asked for, not yet authorized.
    Requested,
    /// Authorized, not yet started.
    Authorized,
    /// Running.
    Started,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
    /// The outcome is not known.
    Unknown,
}

impl From<oath_core::operation::OperationStatus> for OperationState {
    fn from(status: oath_core::operation::OperationStatus) -> Self {
        use oath_core::operation::OperationStatus as S;
        match status {
            S::Requested => Self::Requested,
            S::Authorized => Self::Authorized,
            S::Started => Self::Started,
            S::Completed => Self::Completed,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
            S::Unknown => Self::Unknown,
        }
    }
}

/// A person's settlement of an operation whose outcome was unknown, as the
/// wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationResolution {
    /// The person says the effect happened.
    Happened,
    /// The person says the effect did not happen.
    DidNotHappen,
}

impl From<oath_core::operation::OperationResolution> for OperationResolution {
    fn from(resolution: oath_core::operation::OperationResolution) -> Self {
        use oath_core::operation::OperationResolution as R;
        match resolution {
            R::Happened => Self::Happened,
            R::DidNotHappen => Self::DidNotHappen,
        }
    }
}

impl From<OperationResolution> for oath_core::operation::OperationResolution {
    fn from(resolution: OperationResolution) -> Self {
        match resolution {
            OperationResolution::Happened => Self::Happened,
            OperationResolution::DidNotHappen => Self::DidNotHappen,
        }
    }
}

/// Which part of a task's execution state changed, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskField {
    /// The execution status.
    Status,
    /// The plan the task is following.
    CurrentPlanRef,
    /// The constraints in force.
    ActiveConstraintIds,
    /// What has been finished.
    Completed,
    /// What is being worked on.
    Current,
    /// What is blocked.
    Blocked,
    /// The files in play.
    ActiveFiles,
    /// The symbols in play.
    ActiveSymbols,
    /// The artifacts in play.
    ActiveArtifacts,
    /// What remains unresolved.
    Unresolved,
    /// The structured value that satisfied the task's result schema.
    DeliverableRef,
}

impl From<oath_core::task::TaskStateField> for TaskField {
    fn from(field: oath_core::task::TaskStateField) -> Self {
        use oath_core::task::TaskStateField as F;
        match field {
            F::Status => Self::Status,
            F::CurrentPlanRef => Self::CurrentPlanRef,
            F::ActiveConstraintIds => Self::ActiveConstraintIds,
            F::Completed => Self::Completed,
            F::Current => Self::Current,
            F::Blocked => Self::Blocked,
            F::ActiveFiles => Self::ActiveFiles,
            F::ActiveSymbols => Self::ActiveSymbols,
            F::ActiveArtifacts => Self::ActiveArtifacts,
            F::Unresolved => Self::Unresolved,
            F::DeliverableRef => Self::DeliverableRef,
        }
    }
}

/// The lifecycle state a turn reached, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`]. The design keeps
/// this and [`TurnOutcome`] as two axes recorded beside each other: this answers
/// "did it succeed", that answers "why did it stop". A client is sent both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnState {
    /// Working.
    Running,
    /// Awaiting something outside the loop.
    Waiting,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
}

impl From<oath_core::session::TurnStatus> for TurnState {
    fn from(status: oath_core::session::TurnStatus) -> Self {
        use oath_core::session::TurnStatus as S;
        match status {
            S::Running => Self::Running,
            S::Waiting => Self::Waiting,
            S::Completed => Self::Completed,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
        }
    }
}

/// Where a person said a memory applies, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`]: a domain
/// vocabulary crossing the boundary is converted, never passed through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeAnswer {
    /// This project, for this person.
    Project,
    /// This person, everywhere.
    Everywhere,
}

impl From<oath_core::memory::ScopeAnswer> for ScopeAnswer {
    fn from(answer: oath_core::memory::ScopeAnswer) -> Self {
        match answer {
            oath_core::memory::ScopeAnswer::Project => Self::Project,
            oath_core::memory::ScopeAnswer::Everywhere => Self::Everywhere,
        }
    }
}

impl From<ScopeAnswer> for oath_core::memory::ScopeAnswer {
    fn from(answer: ScopeAnswer) -> Self {
        match answer {
            ScopeAnswer::Project => Self::Project,
            ScopeAnswer::Everywhere => Self::Everywhere,
        }
    }
}

/// A process of a session's that has not ended, as a client is shown it: which
/// it is, the agent and the tool call that started it, how durable it is and
/// when it started. Never its command line, its environment or its sandbox,
/// which is why `process.started` and `process.ended` stay withheld from
/// clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RunningProcess {
    /// The process.
    pub process_id: oath_core::ids::ProcessId,
    /// The agent that started it.
    pub agent_id: AgentId,
    /// The operation of the tool call that started it; absent for one no
    /// call started, such as a Python kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<oath_core::ids::OperationId>,
    /// How durable it is.
    pub lifecycle_class: ProcessLifecycle,
    /// When it started.
    pub started_at: Timestamp,
}

impl RunningProcess {
    /// The client's view of a process an agent started; `None` for one a
    /// plugin's run owns, which belongs to no session.
    #[must_use]
    pub fn from_domain(process: &oath_core::process::Process) -> Option<Self> {
        Some(Self {
            process_id: process.id,
            agent_id: process.owner_agent_id?,
            operation_id: process.operation_id,
            lifecycle_class: process.lifecycle_class.into(),
            started_at: process.started_at,
        })
    }
}

/// How durable a process is, as the wire spells it. A deliberate copy: a
/// durable vocabulary crossing the boundary is converted, never passed through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessLifecycle {
    /// It ends with the supervisor that holds it.
    Attached,
    /// A supervisor may reattach to it across its own restart.
    SupervisedDurable,
}

impl From<oath_core::process::ProcessLifecycleClass> for ProcessLifecycle {
    fn from(class: oath_core::process::ProcessLifecycleClass) -> Self {
        use oath_core::process::ProcessLifecycleClass as C;
        match class {
            C::Attached => Self::Attached,
            C::SupervisedDurable => Self::SupervisedDurable,
        }
    }
}

/// A question a session's root agent put to its person, waiting for their
/// answer: the agent's words and the choices offered, which constrain nothing.
/// A client answers it with `question.answer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PendingQuestion {
    /// What `question.answer` names.
    pub question_id: oath_core::ids::PersonQuestionId,
    /// The root agent that asked.
    pub agent_id: AgentId,
    /// What it asked.
    pub question: String,
    /// The answers it offered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    /// When it was asked.
    pub asked_at: Timestamp,
}

impl PendingQuestion {
    /// The client's view of a pending question.
    #[must_use]
    pub fn from_domain(question: &oath_core::session::PersonQuestion) -> Self {
        Self {
            question_id: question.id,
            agent_id: question.agent_id,
            question: question.question.clone(),
            choices: question.choices.clone(),
            asked_at: question.asked_at,
        }
    }
}

/// A call waiting for its person to sign in to a remote MCP server, or to
/// consent to more there: the integration, where the host would act as them, the
/// authorization server where it is known before discovery, the scopes a sign-in
/// would ask for, and the waiting call. Never a token. A client starts the
/// sign-in with `integration.sign_in` or declines it with
/// `integration.sign_in.decline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PendingSignIn {
    /// The integration's extension: what both methods name.
    pub integration_id: oath_core::ids::ExtensionId,
    /// The integration's configured name.
    pub integration: String,
    /// Its URL: where the host acts as the person once they sign in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The authorization server, where it is known before the sign-in
    /// reads the server's metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The scopes a sign-in would ask for; none asks for the server's own
    /// choice.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// The waiting call's operation, still `REQUESTED`.
    pub operation_id: oath_core::ids::OperationId,
    /// The waiting call's tool, by its local name.
    pub tool: String,
    /// The agent whose call it is: the root's or a child's.
    pub agent_id: AgentId,
    /// The turn that waits: what a client that learned of the wait from a
    /// snapshot, and not from its `turn.waiting`, withdraws its question
    /// by when that turn goes on or ends.
    pub turn_id: TurnId,
    /// When the call was asked for.
    pub requested_at: Timestamp,
    /// Whether the call came from an execution's code, which waits inside
    /// its execution with its turn `RUNNING`, rather than from the model,
    /// whose turn waits. A client says so as it presents the call. Additive:
    /// absent when false, and from an older host's snapshot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_code: bool,
}

/// A project instruction file of the session's folder that changed while
/// an agent of this host could have written it, and is compiled as evidence
/// and not followed until a person accepts it: what `instructions.accept`
/// names. Never its text, which the person reads in their folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnacceptedInstruction {
    /// The folder, an absolute path: what `instructions.accept` names as
    /// its root.
    pub folder: String,
    /// The file, relative to the folder.
    pub path: String,
    /// The digest of its content as last read, which an acceptance names.
    pub digest: String,
    /// When it was last read.
    pub read_at: Timestamp,
    /// The characters it holds that no person can see or that reorder what
    /// they see, each once, as code points (`U+202E`), so a person reviewing
    /// it before accepting is told; absent when it holds none. They are shown
    /// escaped wherever it is shown, and never reach a model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invisible: Vec<String>,
}

/// A tool a session's agent selected that is held back: what a client names to
/// its person with the commands that show and accept it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HeldBackTool {
    /// The integration, by its extension: what `integration.tools.accept`
    /// names.
    pub integration_id: oath_core::ids::ExtensionId,
    /// The integration, by its configured name.
    pub integration: String,
    /// The tool, by its server's name.
    pub tool: String,
    /// The name an agent selected it by.
    pub local_name: String,
    /// The digest of its definition as its server last listed it, which an
    /// acceptance names.
    pub digest: String,
}

/// What a person lets a local server their editor passed do, said as they enable it.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct EditorServerReach {
    /// Read the session's folder, and what its command names besides.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read: bool,
    /// Write in the session's folder, which it then reads too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write: bool,
    /// Reach any site of the web.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web: bool,
    /// Reach any machine of their own network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_network: bool,
}

impl From<oath_core::extension::EditorServerReach> for EditorServerReach {
    fn from(of: oath_core::extension::EditorServerReach) -> Self {
        let oath_core::extension::EditorServerReach {
            read,
            write,
            web,
            own_network,
        } = of;
        Self {
            read,
            write,
            web,
            own_network,
        }
    }
}

impl From<EditorServerReach> for oath_core::extension::EditorServerReach {
    fn from(of: EditorServerReach) -> Self {
        let EditorServerReach {
            read,
            write,
            web,
            own_network,
        } = of;
        Self {
            read,
            write,
            web,
            own_network,
        }
    }
}

/// A scope question waiting for the person: what they asked to be remembered,
/// and whether it is for this project or everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PendingMemoryQuestion {
    /// What `memory.answer_scope` names.
    pub question_id: MemoryScopeQuestionId,
    /// What the person asked to be remembered, in their words.
    pub content: String,
    /// When it was asked.
    pub asked_at: Timestamp,
}

/// What kind of knowledge a memory is, as the wire spells it. A deliberate
/// copy: a durable vocabulary crossing the boundary is converted, never passed
/// through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryKind {
    /// Durable knowledge about the world or the work.
    Fact,
    /// A choice that was made.
    Decision,
    /// Something that must or must not be done.
    Constraint,
    /// What someone wants.
    Preference,
    /// Something observed, as observed.
    Observation,
    /// A claim not yet established.
    Hypothesis,
    /// An approach that failed, and how.
    KnownFailure,
    /// How to do a recurring piece of work.
    Procedure,
    /// A stretch of past work.
    Episode,
    /// Something still to be found out.
    OpenQuestion,
}

impl From<MemoryKind> for oath_core::memory::MemoryType {
    fn from(kind: MemoryKind) -> Self {
        match kind {
            MemoryKind::Fact => Self::Fact,
            MemoryKind::Decision => Self::Decision,
            MemoryKind::Constraint => Self::Constraint,
            MemoryKind::Preference => Self::Preference,
            MemoryKind::Observation => Self::Observation,
            MemoryKind::Hypothesis => Self::Hypothesis,
            MemoryKind::KnownFailure => Self::KnownFailure,
            MemoryKind::Procedure => Self::Procedure,
            MemoryKind::Episode => Self::Episode,
            MemoryKind::OpenQuestion => Self::OpenQuestion,
        }
    }
}

impl From<oath_core::memory::MemoryType> for MemoryKind {
    fn from(kind: oath_core::memory::MemoryType) -> Self {
        use oath_core::memory::MemoryType as T;
        match kind {
            T::Fact => Self::Fact,
            T::Decision => Self::Decision,
            T::Constraint => Self::Constraint,
            T::Preference => Self::Preference,
            T::Observation => Self::Observation,
            T::Hypothesis => Self::Hypothesis,
            T::KnownFailure => Self::KnownFailure,
            T::Procedure => Self::Procedure,
            T::Episode => Self::Episode,
            T::OpenQuestion => Self::OpenQuestion,
        }
    }
}

/// What became of something a person asked memory to do: a wire vocabulary of
/// this document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryOutcome {
    /// It became a memory.
    Remembered,
    /// A memory already said it; this was added to it as evidence.
    Merged,
    /// It became a memory replacing another, which stays as history.
    Superseded,
    /// It is kept as an unverified shadow item.
    Shadow,
    /// It was rejected; `reason` says why.
    Rejected,
    /// The person is asked whether it is for this project or everywhere.
    AwaitingScope,
    /// It was refused before it was recorded; `reason` says why.
    Refused,
}

/// Why a turn's loop stopped, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`]. The other axis;
/// see [`TurnState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnOutcome {
    /// The task's own goal was met.
    TaskComplete,
    /// This turn is done; the task is not.
    TurnComplete,
    /// Stopped pending something outside the loop.
    Waiting,
    /// A budget ran out.
    BudgetExhausted,
    /// Policy refused to let it continue.
    PolicyBlocked,
    /// Stopped by request.
    Cancelled,
    /// It could not continue.
    Failed,
    /// The model declined to answer.
    ///
    /// Not a failure and not an outage: the provider answered, and the answer
    /// was a refusal. A client that rendered this as an error would be telling a
    /// person the system broke when it worked.
    Refused,
    /// Its host stopped while it ran; the task continues in a new turn.
    Interrupted,
}

impl From<oath_core::session::LoopOutcome> for TurnOutcome {
    fn from(outcome: oath_core::session::LoopOutcome) -> Self {
        use oath_core::session::LoopOutcome as O;
        match outcome {
            O::TaskComplete => Self::TaskComplete,
            O::TurnComplete => Self::TurnComplete,
            O::Waiting => Self::Waiting,
            O::BudgetExhausted => Self::BudgetExhausted,
            O::PolicyBlocked => Self::PolicyBlocked,
            O::Cancelled => Self::Cancelled,
            O::Failed => Self::Failed,
            O::Refused => Self::Refused,
            O::Interrupted => Self::Interrupted,
        }
    }
}

/// Why a turn ended, as `turn.completed`'s body carries it: the domain's
/// [`oath_core::session::TurnEnding`], its attempts named by their deployment's
/// configured name and never its identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TurnEndingSummary {
    /// The reason in the person's words.
    pub detail: String,
    /// Each attempt of a failure in the provider; absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<TurnAttemptSummary>,
    /// For a turn its host's stop or death interrupted, that host's last
    /// sign of life.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_last_alive_at: Option<Timestamp>,
    /// For a turn that reached a bound, which. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<TurnBound>,
}

/// What a turn is bounded in, as the wire describes it: a deliberate copy, for the
/// reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnBound {
    /// How many calls of a model it makes.
    ModelCalls,
    /// How many tools it calls.
    ToolCalls,
    /// How often it goes round with nothing of its task changed.
    NoProgress,
    /// How long it runs.
    RunningTime,
    /// What its models read.
    InputTokens,
    /// What they write.
    OutputTokens,
    /// What it costs.
    Cost,
    /// How often it sends to remote agents.
    ExternalCalls,
    /// One a newer host names.
    #[serde(other)]
    Other,
}

impl From<oath_core::session::TurnBound> for TurnBound {
    fn from(bound: oath_core::session::TurnBound) -> Self {
        use oath_core::session::TurnBound as B;
        match bound {
            B::ModelCalls => Self::ModelCalls,
            B::ToolCalls => Self::ToolCalls,
            B::NoProgress => Self::NoProgress,
            B::RunningTime => Self::RunningTime,
            B::InputTokens => Self::InputTokens,
            B::OutputTokens => Self::OutputTokens,
            B::Cost => Self::Cost,
            B::ExternalCalls => Self::ExternalCalls,
        }
    }
}

impl From<&oath_core::session::TurnEnding> for TurnEndingSummary {
    fn from(ending: &oath_core::session::TurnEnding) -> Self {
        Self {
            detail: ending.detail.clone(),
            attempts: ending
                .attempts
                .iter()
                .map(TurnAttemptSummary::from)
                .collect(),
            host_last_alive_at: ending.host_last_alive_at,
            bound: ending.bound.map(Into::into),
        }
    }
}

/// One attempt of a failed chain, as a client is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TurnAttemptSummary {
    /// The deployment tried, by its configured name.
    pub deployment: String,
    /// Its endpoint's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_host: Option<String>,
    /// The class of its failure.
    pub error_class: ProviderErrorClass,
    /// The provider's or the transport's message, bounded and redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl From<&oath_core::session::TurnAttempt> for TurnAttemptSummary {
    fn from(attempt: &oath_core::session::TurnAttempt) -> Self {
        Self {
            deployment: attempt.deployment.clone(),
            endpoint_host: attempt.endpoint_host.clone(),
            error_class: attempt.error_class.into(),
            message: attempt.message.clone(),
        }
    }
}

/// What a turn used, as `turn.completed`'s body carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TurnUsageSummary {
    /// Tokens sent.
    pub input_tokens: u64,
    /// Tokens generated.
    pub output_tokens: u64,
    /// Reasoning tokens billed apart; absent when none was reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    /// Of the tokens generated, those the models thought in, counted within
    /// them; absent when none was reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_tokens: Option<u64>,
    /// Input tokens served from the provider's cache; absent when none was
    /// reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    /// Tokens written to the provider's cache; absent when none was
    /// reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    /// Its cost in micro-units, exactly when it is `PRICED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    /// Whether it has a price.
    pub priced: Priced,
    /// How many model invocations it made.
    pub invocations: u64,
    /// The last call's input tokens against its route's window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextFillSummary>,
}

impl From<&oath_core::session::TurnUsage> for TurnUsageSummary {
    fn from(usage: &oath_core::session::TurnUsage) -> Self {
        Self {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            reasoning_tokens: usage.reasoning_tokens,
            thinking_tokens: usage.thinking_tokens,
            cached_input_tokens: usage.cached_input_tokens,
            cache_write_tokens: usage.cache_write_tokens,
            cost_micros: usage.cost_micros,
            priced: usage.priced.into(),
            invocations: usage.invocations,
            context: usage.context.map(|fill| ContextFillSummary {
                input_tokens: fill.input_tokens,
                context_limit: fill.context_limit,
            }),
        }
    }
}

/// How full a route's window was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextFillSummary {
    /// The last call's input tokens.
    pub input_tokens: u64,
    /// Its route's window.
    pub context_limit: u64,
}

/// Whether a turn's usage has a price, as the wire describes it. A deliberate
/// copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Priced {
    /// Every invocation had a cost.
    Priced,
    /// Some deployment declared no price: "not priced", never zero.
    Unpriced,
    /// Covered by the plan of the account the calls were made with.
    Plan,
}

impl From<Priced> for oath_core::session::Priced {
    fn from(priced: Priced) -> Self {
        match priced {
            Priced::Priced => Self::Priced,
            Priced::Unpriced => Self::Unpriced,
            Priced::Plan => Self::Plan,
        }
    }
}

impl From<oath_core::session::Priced> for Priced {
    fn from(priced: oath_core::session::Priced) -> Self {
        use oath_core::session::Priced as P;
        match priced {
            P::Priced => Self::Priced,
            P::Unpriced => Self::Unpriced,
            P::Plan => Self::Plan,
        }
    }
}

/// What is known of what a provider billed for a model call, as the wire
/// describes it. A deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Billing {
    /// Its usage is what the provider billed, nothing where it reported none.
    Reported,
    /// Its request never left the host: nothing was billed.
    NotSent,
    /// It may have been billed more than its usage says, up to what it was
    /// admitted to spend, its answer lost or its host stopped while it ran.
    AtMost,
}

impl From<oath_core::inference::Billing> for Billing {
    fn from(billing: oath_core::inference::Billing) -> Self {
        use oath_core::inference::Billing as B;
        match billing {
            B::Reported => Self::Reported,
            B::NotSent => Self::NotSent,
            B::AtMost => Self::AtMost,
        }
    }
}

/// Why a provider call failed, as the wire describes it. A deliberate copy, for
/// the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProviderErrorClass {
    /// The provider throttled the request.
    RateLimit,
    /// The account's plan reached its usage limit.
    UsageLimit,
    /// The provider was overloaded.
    Overloaded,
    /// The credential was refused.
    Authentication,
    /// The credential may not do this.
    Authorization,
    /// The account cannot pay: out of credit, or at a limit on its spending.
    Billing,
    /// The request exceeded the model's window.
    ContextOverflow,
    /// A parameter was not supported.
    UnsupportedParameter,
    /// The request was malformed.
    InvalidRequest,
    /// The provider does not serve the model or the endpoint.
    NotFound,
    /// A tool schema was rejected.
    InvalidToolSchema,
    /// The provider failed internally.
    ProviderInternal,
    /// The call's connection failed: never made, or lost before its answer
    /// was whole.
    Network,
    /// The call did not return in time.
    Timeout,
    /// The call was cancelled.
    Cancelled,
    /// The model declined on safety grounds.
    SafetyRefusal,
    /// The provider's content policy blocked the request.
    ContentPolicy,
    /// Unclassified.
    Unknown,
}

impl From<oath_core::inference::RetryReason> for ProviderErrorClass {
    fn from(class: oath_core::inference::RetryReason) -> Self {
        use oath_core::inference::RetryReason as R;
        match class {
            R::RateLimit => Self::RateLimit,
            R::UsageLimit => Self::UsageLimit,
            R::Overloaded => Self::Overloaded,
            R::Authentication => Self::Authentication,
            R::Authorization => Self::Authorization,
            R::Billing => Self::Billing,
            R::ContextOverflow => Self::ContextOverflow,
            R::UnsupportedParameter => Self::UnsupportedParameter,
            R::InvalidRequest => Self::InvalidRequest,
            R::NotFound => Self::NotFound,
            R::InvalidToolSchema => Self::InvalidToolSchema,
            R::ProviderInternal => Self::ProviderInternal,
            R::Network => Self::Network,
            R::Timeout => Self::Timeout,
            R::Cancelled => Self::Cancelled,
            R::SafetyRefusal => Self::SafetyRefusal,
            R::ContentPolicy => Self::ContentPolicy,
            R::Unknown => Self::Unknown,
        }
    }
}

/// What one of the covers of a process's sandbox is for, in `sandbox.cover.changed`. A deliberate
/// copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverKind {
    /// It hides a secret.
    Secret,
    /// It shows a repository's settings without the credential in them.
    Credential,
    /// It holds read-only what no process may change.
    ReadOnly,
    /// It keeps a socket or a FIFO of a program outside out of reach.
    Channel,
    /// It shows a program as it was approved, in place of the file there.
    Program,
}

/// What became of the paths `sandbox.cover.changed` names. A deliberate copy, for the reason given
/// on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverOutcome {
    /// Each was replaced, and is covered again.
    LaidAgain,
    /// Each is a secret that came where there was none, and is hidden from the process.
    Hidden,
    /// Each is a secret that came where there was none and may be the process's own, so it is left
    /// readable to it.
    LeftReadable,
    /// The process was ended.
    Ended,
    /// Each was replaced, and what came is there no longer: the process may have read it, or taken
    /// it to where it can.
    NoLongerThere,
    /// Each is hidden again, and the process may still have open what it opened before that.
    MayBeOpen,
    /// The process has ended, and what was put there while it ran was set aside.
    SetAside,
}

/// How far a proposed change of settings reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingReach {
    /// The session it was proposed in, and no file.
    Session,
    /// Every session from now on.
    FromNowOn,
}

impl From<oath_core::setting::SettingReach> for SettingReach {
    fn from(of: oath_core::setting::SettingReach) -> Self {
        use oath_core::setting::SettingReach as Of;
        match of {
            Of::Session => Self::Session,
            Of::FromNowOn => Self::FromNowOn,
        }
    }
}

/// What applying a proposed change takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingNeeds {
    /// A yes to what its person is shown.
    Yes,
    /// Its person's own hand: a command they type, or an edit.
    Hand,
}

impl From<oath_core::setting::SettingNeeds> for SettingNeeds {
    fn from(of: oath_core::setting::SettingNeeds) -> Self {
        use oath_core::setting::SettingNeeds as Of;
        match of {
            Of::Yes => Self::Yes,
            Of::Hand => Self::Hand,
        }
    }
}

/// Where a proposed change is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingProposalStatus {
    /// Its person has not answered.
    Waiting,
    /// They applied it.
    Applied,
    /// They applied it, and undid it since.
    Undone,
    /// It will not be applied.
    Dismissed,
}

impl From<oath_core::setting::SettingProposalStatus> for SettingProposalStatus {
    fn from(of: oath_core::setting::SettingProposalStatus) -> Self {
        use oath_core::setting::SettingProposalStatus as Of;
        match of {
            Of::Waiting => Self::Waiting,
            Of::Applied => Self::Applied,
            Of::Undone => Self::Undone,
            Of::Dismissed => Self::Dismissed,
        }
    }
}

/// Why a proposed change will not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingDismissal {
    /// Its person said no.
    SaidNo,
    /// Another of the same session took its place.
    Replaced,
    /// Nobody answered it in the time one is kept, or too many waited.
    Lapsed,
    /// Its person's files say it already.
    MadeElsewhere,
}

impl From<oath_core::setting::SettingDismissal> for SettingDismissal {
    fn from(of: oath_core::setting::SettingDismissal) -> Self {
        use oath_core::setting::SettingDismissal as Of;
        match of {
            Of::SaidNo => Self::SaidNo,
            Of::Replaced => Self::Replaced,
            Of::Lapsed => Self::Lapsed,
            Of::MadeElsewhere => Self::MadeElsewhere,
        }
    }
}

/// How its person applied a proposed change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingAct {
    /// By a yes to what a client showed them.
    Yes,
    /// By a command they typed at a terminal.
    Command,
}

impl From<oath_core::setting::SettingAct> for SettingAct {
    fn from(of: oath_core::setting::SettingAct) -> Self {
        use oath_core::setting::SettingAct as Of;
        match of {
            Of::Yes => Self::Yes,
            Of::Command => Self::Command,
        }
    }
}

/// A change of their settings that a person's agent proposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingProposalEntry {
    /// What its person calls it by.
    pub proposal: u32,
    /// The session it was proposed in.
    pub session_id: SessionId,
    /// The settings it is of, by their keys.
    pub keys: Vec<String>,
    /// How far it reaches.
    pub reach: SettingReach,
    /// What applying it takes.
    pub needs: SettingNeeds,
    /// Where it is.
    pub status: SettingProposalStatus,
    /// When it was proposed.
    pub proposed_at: Timestamp,
    /// When it was applied, undone or let go, the last of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<Timestamp>,
}

impl From<&oath_core::setting::SettingProposal> for SettingProposalEntry {
    fn from(of: &oath_core::setting::SettingProposal) -> Self {
        Self {
            proposal: of.number,
            session_id: of.session_id,
            keys: of.keys.clone(),
            reach: of.reach.into(),
            needs: of.needs.into(),
            status: of.status.into(),
            proposed_at: of.proposed_at,
            settled_at: of.settled_at,
        }
    }
}

/// What a person is shown before they answer a proposal, or undo one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingProposalShown {
    /// The host's words, a line each.
    pub lines: Vec<String>,
    /// The words in a file it would write, for an agent or their person to read, a line each: the
    /// agent's, which a client shows apart and says to be so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<String>,
    /// The agent's reason, which a client shows apart and says to be the agent's; empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// What others wrote that its session had read as it proposed this, in the host's words, a line
    /// each: a page, a server's answer, a worker's. Empty where there was nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beside: Vec<String>,
    /// What applying it takes, by their files as they are now.
    pub needs: SettingNeeds,
    /// Whether it would do something else than when it was proposed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub changed: bool,
    /// The setting, or the file, whose name its person types out to apply it by hand, in place of a letter:
    /// one that names a program, or lets an agent do more, or says who reads what they say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_out: Option<String>,
    /// Whether it is an undoing that is shown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub undoing: bool,
    /// What the answer names.
    pub digest: oath_core::artifact::ContentDigest,
}

/// Where the key a deployment is asked with is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingServerKey {
    /// It is asked with none.
    NoneNeeded,
    /// It is kept where it is read from.
    Kept,
    /// It is kept nowhere yet, and its person has to give it.
    Wanted,
    /// It is an account or an identity that is signed in to and no key.
    SignedInTo,
    /// It cannot be read, for the reason beside.
    Unread,
}

/// A deployment a change of settings made, or whose address or sign-in it changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingServer {
    /// Its name.
    pub deployment: String,
    /// The host its requests go to, or its provider's name where that is its own.
    pub goes_to: String,
    /// The way it signs in, by its name; absent for one asked without.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    /// Where its key is.
    pub key: SettingServerKey,
    /// What is to be said of that; absent where nothing is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub said: Option<String>,
}

/// One path of [`CoverChanged`]'s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CoverPath {
    /// The path, relative to the session's folder, or from `~`.
    pub path: String,
    /// What the cover is for.
    pub kind: CoverKind,
}

/// The body of `sandbox.cover.changed`: something a process is kept from was replaced or made while
/// it ran, and what became of it ([`crate::cover_words::words`] says it as a person is told).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CoverChanged {
    /// The process.
    pub process_id: oath_core::ids::ProcessId,
    /// What it runs, shortened.
    pub command: String,
    /// What became of the paths.
    pub outcome: CoverOutcome,
    /// The first of them.
    pub covers: Vec<CoverPath>,
    /// How many there were in all.
    pub count: u32,
    /// Why the process was ended, where it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The folder what was set aside is kept in, to be moved back from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_in: Option<String>,
}

impl From<&oath_core::event::SandboxCoverChanged> for CoverChanged {
    fn from(changed: &oath_core::event::SandboxCoverChanged) -> Self {
        use oath_core::sandbox::{CoverKind as Kind, CoverOutcome as Outcome};
        Self {
            process_id: changed.process_id,
            command: changed.command.clone(),
            outcome: match changed.outcome {
                Outcome::LaidAgain => CoverOutcome::LaidAgain,
                Outcome::Hidden => CoverOutcome::Hidden,
                Outcome::LeftReadable => CoverOutcome::LeftReadable,
                Outcome::Ended => CoverOutcome::Ended,
                Outcome::NoLongerThere => CoverOutcome::NoLongerThere,
                Outcome::MayBeOpen => CoverOutcome::MayBeOpen,
                Outcome::SetAside => CoverOutcome::SetAside,
            },
            covers: changed
                .covers
                .iter()
                .map(|cover| CoverPath {
                    path: cover.path.clone(),
                    kind: match cover.kind {
                        Kind::Secret => CoverKind::Secret,
                        Kind::Credential => CoverKind::Credential,
                        Kind::ReadOnly => CoverKind::ReadOnly,
                        Kind::Channel => CoverKind::Channel,
                        Kind::Program => CoverKind::Program,
                    },
                })
                .collect(),
            count: changed.count,
            reason: changed.reason.clone(),
            kept_in: changed.kept_in.clone(),
        }
    }
}

impl From<CoverChanged> for oath_core::event::SandboxCoverChanged {
    fn from(changed: CoverChanged) -> Self {
        use oath_core::sandbox::{CoverKind as Kind, CoverOutcome as Outcome};
        Self {
            process_id: changed.process_id,
            operation_id: None,
            command: changed.command,
            outcome: match changed.outcome {
                CoverOutcome::LaidAgain => Outcome::LaidAgain,
                CoverOutcome::Hidden => Outcome::Hidden,
                CoverOutcome::LeftReadable => Outcome::LeftReadable,
                CoverOutcome::Ended => Outcome::Ended,
                CoverOutcome::NoLongerThere => Outcome::NoLongerThere,
                CoverOutcome::MayBeOpen => Outcome::MayBeOpen,
                CoverOutcome::SetAside => Outcome::SetAside,
            },
            covers: changed
                .covers
                .into_iter()
                .map(|cover| oath_core::event::CoverChange {
                    path: cover.path,
                    kind: match cover.kind {
                        CoverKind::Secret => Kind::Secret,
                        CoverKind::Credential => Kind::Credential,
                        CoverKind::ReadOnly => Kind::ReadOnly,
                        CoverKind::Channel => Kind::Channel,
                        CoverKind::Program => Kind::Program,
                    },
                })
                .collect(),
            count: changed.count,
            exposed_micros: 0,
            paused_micros: 0,
            reason: changed.reason,
            kept_in: changed.kept_in,
        }
    }
}

/// What `inference.noted` tells of how a deployment serves. A deliberate copy,
/// for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServingNoteKind {
    /// A turn on it goes on without the reasoning it had, its server having
    /// refused it.
    ReasoningNotCarried,
    /// A turn's calls are written out as text on it, its server having refused
    /// them as calls.
    CallsAsText,
    /// The call's prompt passed the length its higher price begins at.
    LongPrompt,
    /// A call asked for at a faster speed was served at the ordinary one, and those after it
    /// are: for a while where the frame says `for_now`, the faster being at its limit, and
    /// else until the host restarts, its server having refused it.
    OrdinarySpeed,
    /// Its server refused the setting named, so its calls go without it.
    SettingRefused,
    /// An answer said its call ran elsewhere than its person asked.
    RanElsewhere,
}

/// What cut a model's answer off before its end, as
/// `session.assistant_message.completed` says it. A deliberate copy, for the
/// reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CutBy {
    /// It reached the most one answer may write.
    OutputLimit,
    /// It filled its model's window.
    ContextWindow,
    /// The connection to its provider was lost, or went quiet.
    CallFailed,
    /// Its person said something its turn was to hear at once.
    PersonSpoke,
}

impl CutBy {
    /// What a client says after a message so cut off.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::OutputLimit => "cut off at the output limit: none of its tool calls ran",
            Self::ContextWindow => {
                "cut off where it filled the model's window: none of its tool calls ran"
            }
            Self::CallFailed => {
                "cut off where the connection to its provider was lost: none of its tool calls ran"
            }
            Self::PersonSpoke => "cut off where you spoke: none of its tool calls ran",
        }
    }
}

impl From<oath_core::event::CutBy> for CutBy {
    fn from(by: oath_core::event::CutBy) -> Self {
        use oath_core::event::CutBy as C;
        match by {
            C::OutputLimit => Self::OutputLimit,
            C::ContextWindow => Self::ContextWindow,
            C::CallFailed => Self::CallFailed,
            C::PersonSpoke => Self::PersonSpoke,
        }
    }
}

/// One thing an answer took from a file its model was shown, as
/// `session.assistant_message.completed` says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CitedSource {
    /// The file, as the answer names it.
    pub name: String,
    /// Its path in the workspace, where it is a file there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Its address, where it is a page of the web: what a link to it opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Where in it, as a person writes it: `p. 5`, `slide 3`, `sheet Costs`, `4:30`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
    /// The page, where the place is one: what a viewer is opened at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<u32>,
    /// Its words there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<String>,
    /// Whether the host found the words there; absent where it could not be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
}

impl From<&oath_core::citation::Citation> for CitedSource {
    fn from(cited: &oath_core::citation::Citation) -> Self {
        use oath_core::citation::{CitationStanding, Place};
        Self {
            name: cited.name.clone(),
            path: cited.path.clone(),
            address: cited.address.clone(),
            place: cited.place.as_ref().map(ToString::to_string),
            page: match cited.place {
                Some(Place::Page { number }) => Some(number),
                _ => None,
            },
            words: cited.words.clone(),
            found: match cited.standing {
                CitationStanding::Found => Some(true),
                CitationStanding::NotFound => Some(false),
                CitationStanding::Unchecked => None,
            },
        }
    }
}

/// What `agent.thinking.delta` carries a part of. A deliberate copy, for the
/// reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Thinking {
    /// What the model writes for the person as it works.
    Progress,
    /// Its reasoning, summarized by its provider or as its server gives it.
    Reasoning,
}

impl From<oath_core::event::Thinking> for Thinking {
    fn from(said: oath_core::event::Thinking) -> Self {
        use oath_core::event::Thinking as T;
        match said {
            T::Progress => Self::Progress,
            T::Reasoning => Self::Reasoning,
        }
    }
}

/// Whether a person watches the turn a request starts, as the wire
/// describes it: turn intents, a deliberate copy, for the reason given on
/// [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnIntent {
    /// A person watches it from the client that sent the request.
    Interactive,
    /// No person is known to watch it.
    Unattended,
}

impl From<oath_core::session::TurnIntent> for TurnIntent {
    fn from(intent: oath_core::session::TurnIntent) -> Self {
        use oath_core::session::TurnIntent as I;
        match intent {
            I::Interactive => Self::Interactive,
            I::Unattended => Self::Unattended,
        }
    }
}

impl From<TurnIntent> for oath_core::session::TurnIntent {
    fn from(intent: TurnIntent) -> Self {
        match intent {
            TurnIntent::Interactive => Self::Interactive,
            TurnIntent::Unattended => Self::Unattended,
        }
    }
}

/// Why a task was not continued by itself, as the wire describes it. A
/// deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContinuationHeldReason {
    /// Its host was down for an hour or more.
    DownTooLong,
    /// Its latest turns were interrupted three times in a row.
    InterruptedRepeatedly,
    /// Its interrupted turn began before the store was restored from a
    /// backup.
    Restored,
}

impl From<oath_core::session::ContinuationHeldReason> for ContinuationHeldReason {
    fn from(reason: oath_core::session::ContinuationHeldReason) -> Self {
        use oath_core::session::ContinuationHeldReason as R;
        match reason {
            R::DownTooLong => Self::DownTooLong,
            R::InterruptedRepeatedly => Self::InterruptedRepeatedly,
            R::Restored => Self::Restored,
        }
    }
}

/// How a structured value was produced, as the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`]. Not two levels
/// of trust: puts both production paths through the same host validation, so a
/// value a client is shown satisfied its schema whichever produced it. What
/// this supports is diagnosis and review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StructuredOutputMechanism {
    /// The provider constrained its own output to the requested schema.
    ProviderConstrained,
    /// The provider could not, policy permitted a fallback, and the host
    /// extracted the value by deterministic parsing.
    FallbackParsed,
}

impl From<oath_core::inference::StructuredOutputMechanism> for StructuredOutputMechanism {
    fn from(mechanism: oath_core::inference::StructuredOutputMechanism) -> Self {
        use oath_core::inference::StructuredOutputMechanism as M;
        match mechanism {
            M::ProviderConstrained => Self::ProviderConstrained,
            M::FallbackParsed => Self::FallbackParsed,
        }
    }
}

/// Whose word a session's title is. A deliberate copy, for the reason given on
/// [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TitledBy {
    /// Its person's, which stands.
    Person,
    /// Its agent's.
    Agent,
    /// Nobody's: how its first prompt begins.
    Prompt,
}

impl From<oath_core::session::TitleGiver> for TitledBy {
    fn from(by: oath_core::session::TitleGiver) -> Self {
        use oath_core::session::TitleGiver as By;
        match by {
            By::Person => Self::Person,
            By::Agent => Self::Agent,
            By::Prompt => Self::Prompt,
        }
    }
}

/// How fast a session's calls are served. A deliberate copy, for the reason
/// given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CallSpeed {
    /// The ordinary speed.
    Standard,
    /// The provider's faster one, at about twice the price.
    Fast,
    /// OpenAI's fastest, at three to six times the price.
    Ultrafast,
}

impl CallSpeed {
    /// Its name as a person types it: `fast`.
    #[must_use]
    pub fn word(self) -> &'static str {
        oath_core::inference::Speed::from(self).word()
    }
}

impl From<CallSpeed> for oath_core::inference::Speed {
    fn from(speed: CallSpeed) -> Self {
        match speed {
            CallSpeed::Standard => Self::Standard,
            CallSpeed::Fast => Self::Fast,
            CallSpeed::Ultrafast => Self::Ultrafast,
        }
    }
}

impl From<oath_core::inference::Speed> for CallSpeed {
    fn from(speed: oath_core::inference::Speed) -> Self {
        use oath_core::inference::Speed as S;
        match speed {
            S::Standard => Self::Standard,
            S::Fast => Self::Fast,
            S::Ultrafast => Self::Ultrafast,
        }
    }
}

/// How much reasoning a route asked for, or a session's turns prefer, as
/// the wire describes it.
///
/// A deliberate copy, for the reason given on [`SessionState`]. Not carried by
/// any event this build exposes; a session's snapshot carries it
/// ([`ReasoningSummary`]), and `session.set_reasoning` takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasoningEffort {
    /// None.
    Off,
    /// The least the model offers.
    Minimal,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Higher than high.
    Xhigh,
    /// The most the model offers.
    Max,
}

impl ReasoningEffort {
    /// Its name as a person types it: `medium`.
    #[must_use]
    pub fn word(self) -> &'static str {
        oath_core::inference::ReasoningIntensity::from(self).word()
    }
}

impl From<ReasoningEffort> for oath_core::inference::ReasoningIntensity {
    fn from(level: ReasoningEffort) -> Self {
        use ReasoningEffort as E;
        match level {
            E::Off => Self::Off,
            E::Minimal => Self::Minimal,
            E::Low => Self::Low,
            E::Medium => Self::Medium,
            E::High => Self::High,
            E::Xhigh => Self::Xhigh,
            E::Max => Self::Max,
        }
    }
}

impl From<oath_core::inference::ReasoningIntensity> for ReasoningEffort {
    fn from(level: oath_core::inference::ReasoningIntensity) -> Self {
        use oath_core::inference::ReasoningIntensity as R;
        match level {
            R::Off => Self::Off,
            R::Minimal => Self::Minimal,
            R::Low => Self::Low,
            R::Medium => Self::Medium,
            R::High => Self::High,
            R::Xhigh => Self::Xhigh,
            R::Max => Self::Max,
        }
    }
}

/// An answer to an approval request, as a client gives it (resolution, in the
/// protocol's own spelling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalAnswer {
    /// No.
    Denied,
    /// Yes, for this one use.
    AllowedOnce,
    /// Yes, for the rest of the task.
    AllowedTask,
    /// Yes, for the rest of the session.
    AllowedSession,
    /// Yes, from now on: a standing policy rule.
    AllowedPolicy,
}

impl From<ApprovalResolution> for ApprovalAnswer {
    fn from(resolution: ApprovalResolution) -> Self {
        match resolution {
            ApprovalResolution::Denied => Self::Denied,
            ApprovalResolution::AllowedOnce => Self::AllowedOnce,
            ApprovalResolution::AllowedTask => Self::AllowedTask,
            ApprovalResolution::AllowedSession => Self::AllowedSession,
            ApprovalResolution::AllowedPolicy => Self::AllowedPolicy,
        }
    }
}

impl From<ApprovalAnswer> for ApprovalResolution {
    fn from(answer: ApprovalAnswer) -> Self {
        match answer {
            ApprovalAnswer::Denied => Self::Denied,
            ApprovalAnswer::AllowedOnce => Self::AllowedOnce,
            ApprovalAnswer::AllowedTask => Self::AllowedTask,
            ApprovalAnswer::AllowedSession => Self::AllowedSession,
            ApprovalAnswer::AllowedPolicy => Self::AllowedPolicy,
        }
    }
}

/// What policy said, as `policy.explain` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyVerdictSummary {
    /// A grant may be minted.
    Allow,
    /// Refused by policy.
    Deny,
    /// A principal must decide first.
    RequireApproval,
    /// No rule spoke; the decision rests on grants alone.
    NoApplicableRule,
}

/// Whose authority a rule speaks with, as a client sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicySource {
    /// Built into the host.
    CompiledSafety,
    /// The system administrator.
    System,
    /// The user.
    User,
    /// The workspace's own configuration.
    Workspace,
    /// The agent profile.
    Profile,
    /// The task.
    Task,
    /// An override for one session.
    SessionOverride,
}

impl From<PolicyLayer> for PolicySource {
    fn from(layer: PolicyLayer) -> Self {
        match layer {
            PolicyLayer::CompiledSafety => Self::CompiledSafety,
            PolicyLayer::System => Self::System,
            PolicyLayer::User => Self::User,
            PolicyLayer::Workspace => Self::Workspace,
            PolicyLayer::Profile => Self::Profile,
            PolicyLayer::Task => Self::Task,
            PolicyLayer::SessionOverride => Self::SessionOverride,
        }
    }
}

/// What a rule says, as a client sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleEffect {
    /// Permits a grant.
    Allow,
    /// Refuses.
    Deny,
    /// Asks a principal first.
    RequireApproval,
}

impl From<PolicyEffect> for RuleEffect {
    fn from(effect: PolicyEffect) -> Self {
        match effect {
            PolicyEffect::Allow => Self::Allow,
            PolicyEffect::Deny => Self::Deny,
            PolicyEffect::RequireApproval => Self::RequireApproval,
        }
    }
}

/// What became of one matching rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleStanding {
    /// It decided the verdict.
    Decisive,
    /// It agreed with the verdict.
    Concurring,
    /// A more restrictive rule overrode it.
    Overridden,
    /// Ignored: its origin was untrusted and it did not deny.
    Discounted,
    /// A requirement for approval that a standing approval answered.
    Satisfied,
}

/// One rule `policy.explain` weighed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConsideredRule {
    /// The rule.
    pub rule_id: PolicyRuleId,
    /// Whose authority it spoke with.
    pub source: PolicySource,
    /// What it said.
    pub effect: RuleEffect,
    /// Whether its origin was trusted.
    pub trusted: bool,
    /// What became of it.
    pub standing: RuleStanding,
    /// The rule that overrode or answered it, for those two standings.
    pub by_rule_id: Option<PolicyRuleId>,
    /// The policy file it was read from, if it was.
    pub file: Option<String>,
}

/// One of a person's standing rules as `policy.rules` lists it: what it speaks
/// about and applies to, what it says and with whose authority, where it came
/// from, and whether it is withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StandingRuleSummary {
    /// The rule, which `policy.rule.revoke` names.
    pub rule_id: PolicyRuleId,
    /// The capability it speaks about, in its textual form, or the policy
    /// setting a setting's rule names.
    pub subject: String,
    /// What it applies to, described: `anything` for a rule over every
    /// resource, and for a setting's rule, which applies to none.
    pub resource: String,
    /// What it says.
    pub effect: RuleEffect,
    /// Whose authority it speaks with: its layer.
    pub source: PolicySource,
    /// Whether its origin was trusted. An untrusted rule only denies.
    pub trusted: bool,
    /// Where it came from.
    pub origin: AuthorityOrigin,
    /// When it was recorded.
    pub created_at: Timestamp,
    /// When it was withdrawn; absent while it is in force. A withdrawn rule
    /// is never evaluated, and is listed only when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_at: Option<Timestamp>,
}

/// One live grant as `grant.list` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GrantSummary {
    /// The grant, which `grant.revoke` names.
    pub grant_id: GrantId,
    /// What it authorizes, in its textual form.
    pub capability: String,
    /// What it applies to, described.
    pub resource: String,
    /// How long it lasts.
    pub lasts: GrantLasts,
    /// The session its holder works in, when it serves one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Where it came from: an answer, a file, the default set, a rule
    /// built into the host, another of the person's acts, or a grant it was
    /// delegated from.
    pub origin: AuthorityOrigin,
    /// The rule it was minted under, when one minted it: a file's, a
    /// standing answer's or the host's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<PolicyRuleId>,
    /// When it was issued.
    pub created_at: Timestamp,
    /// When it expires, for a lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// Where a standing rule or a grant came from, as a person is told it. A wire
/// vocabulary of the protocol's own: the domain records each origin in its own
/// field (a rule's `approved_by` or `provenance`, a grant's issuer), which the
/// host reads into one of these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum AuthorityOrigin {
    /// A person's answer to an approval: the approval, the session it was
    /// asked in and when it was answered, where the host still holds them.
    Answer {
        /// The approval answered.
        approval_id: ApprovalRequestId,
        /// The answer given, where the host still holds it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answer: Option<ApprovalAnswer>,
        /// The session it was asked in.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
        /// When it was answered.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answered_at: Option<Timestamp>,
    },
    /// A policy file, by its path. A rule from a file is withdrawn by
    /// editing the file.
    File {
        /// The file the rule was read from.
        path: String,
    },
    /// The host's configuration: `grants.default` in `config.toml`, a
    /// command's `--allow`, or the built-in tool set when neither says.
    DefaultSet,
    /// A rule built into the host.
    BuiltIn,
    /// Another act of the person's, an extension's enabling among them,
    /// undone by undoing that act.
    Host,
    /// Delegated from another grant, a parent's to its child.
    Delegated {
        /// The grant it was derived from.
        parent_grant_id: GrantId,
    },
}

/// How long a grant lasts, as the wire describes it: grant lifetimes, converted
/// member for member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GrantLasts {
    /// One use.
    OneUse,
    /// One operation.
    Operation,
    /// One turn.
    Turn,
    /// Until its task ends.
    Task,
    /// Until its session ends.
    Session,
    /// Until it expires.
    TimeLease,
    /// Minted on use under a standing rule, for as long as the rule allows.
    PersistentPolicyDerived,
}

/// Fallible, as [`ExtensionKind`]'s is: a lifetime a later build adds is
/// refused rather than shown as another.
impl TryFrom<oath_core::capability::GrantLifetime> for GrantLasts {
    type Error = oath_core::capability::GrantLifetime;

    fn try_from(lifetime: oath_core::capability::GrantLifetime) -> Result<Self, Self::Error> {
        use oath_core::capability::GrantLifetime as L;
        Ok(match lifetime {
            L::OneUse => Self::OneUse,
            L::Operation => Self::Operation,
            L::Turn => Self::Turn,
            L::Task => Self::Task,
            L::Session => Self::Session,
            L::TimeLease => Self::TimeLease,
            L::PersistentPolicyDerived => Self::PersistentPolicyDerived,
            other => return Err(other),
        })
    }
}

/// What an extension is (converted). A runtime plugin has a wire value, as the
/// host stores one; the conversion stays fallible, so a class a later build adds is refused
/// rather than invented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtensionKind {
    /// A `SKILL.md` and its files.
    DeclarativeSkill,
    /// A skill with typed exports run in its own environment.
    ExecutableSkill,
    /// An MCP server.
    ExternalIntegration,
    /// A runtime plugin.
    RuntimePlugin,
}

impl TryFrom<oath_core::extension::ExtensionClass> for ExtensionKind {
    type Error = oath_core::extension::ExtensionClass;

    fn try_from(class: oath_core::extension::ExtensionClass) -> Result<Self, Self::Error> {
        use oath_core::extension::ExtensionClass as C;
        match class {
            C::DeclarativeSkill => Ok(Self::DeclarativeSkill),
            C::ExecutableSkill => Ok(Self::ExecutableSkill),
            C::ExternalIntegration => Ok(Self::ExternalIntegration),
            C::RuntimePlugin => Ok(Self::RuntimePlugin),
        }
    }
}

/// Where an extension was read from (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtensionOrigin {
    /// The system configuration.
    System,
    /// The person's configuration.
    User,
    /// A trusted project.
    Project,
    /// An editor, for one session.
    Editor,
}

impl From<oath_core::extension::ExtensionSource> for ExtensionOrigin {
    fn from(source: oath_core::extension::ExtensionSource) -> Self {
        use oath_core::extension::ExtensionSource as S;
        match source {
            S::System => Self::System,
            S::User => Self::User,
            S::Project => Self::Project,
            S::Editor => Self::Editor,
        }
    }
}

/// How much of the trace a runtime plugin may see (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TraceExport {
    /// Identities, kinds, timings, sizes and outcomes; no content.
    Metadata,
    /// Metadata and content redacted for export.
    Safe,
}

impl From<oath_core::plugin::ExportVisibility> for TraceExport {
    fn from(visibility: oath_core::plugin::ExportVisibility) -> Self {
        use oath_core::plugin::ExportVisibility as V;
        match visibility {
            V::Metadata => Self::Metadata,
            V::Safe => Self::Safe,
        }
    }
}

impl From<TraceExport> for oath_core::plugin::ExportVisibility {
    fn from(visibility: TraceExport) -> Self {
        match visibility {
            TraceExport::Metadata => Self::Metadata,
            TraceExport::Safe => Self::Safe,
        }
    }
}

/// Whether an extension takes part (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtensionState {
    /// Found, and taking part where its source allows without an enable.
    Available,
    /// A person enabled it.
    Enabled,
    /// A person disabled it, or its digest changed.
    Disabled,
}

impl From<oath_core::extension::ExtensionStatus> for ExtensionState {
    fn from(status: oath_core::extension::ExtensionStatus) -> Self {
        use oath_core::extension::ExtensionStatus as S;
        match status {
            S::Available => Self::Available,
            S::Enabled => Self::Enabled,
            S::Disabled => Self::Disabled,
        }
    }
}

/// How an MCP server is reached (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IntegrationLink {
    /// A local server over its standard input and output.
    Stdio,
    /// A remote server over streamable HTTP.
    Http,
}

impl From<oath_core::extension::IntegrationTransport> for IntegrationLink {
    fn from(transport: oath_core::extension::IntegrationTransport) -> Self {
        use oath_core::extension::IntegrationTransport as T;
        match transport {
            T::Stdio => Self::Stdio,
            T::Http => Self::Http,
        }
    }
}

/// What an MCP tool may do, as a person classified it (converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ToolEffect {
    /// Reads only.
    Read,
    /// Anything else.
    Write,
}

impl From<oath_core::extension::ToolClassification> for ToolEffect {
    fn from(classification: oath_core::extension::ToolClassification) -> Self {
        use oath_core::extension::ToolClassification as C;
        match classification {
            C::Read => Self::Read,
            C::Write => Self::Write,
        }
    }
}

/// Every wire vocabulary this protocol publishes, in one place.
///
/// Not sent: it exists so `schemas/vocabularies.schema.json` has a root that
/// names each vocabulary, including the ones that today travel only inside an
/// event body. Event bodies are not yet typed (defers that), so without this
/// root those vocabularies would be public contract values with nothing
/// published about them, and `just schema-check` would not see one widen.
///
/// Adding a vocabulary to the boundary means adding it here, which is a visible
/// line in a generated file rather than a silent recompile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Vocabularies {
    /// See [`SessionState`].
    pub session_state: SessionState,
    /// See [`TaskState`].
    pub task_state: TaskState,
    /// See [`AgentState`].
    pub agent_state: AgentState,
    /// See [`FinishReason`].
    pub finish_reason: FinishReason,
    /// See [`OperationState`].
    pub operation_state: OperationState,
    /// See [`TaskField`].
    pub task_field: TaskField,
    /// See [`TurnState`].
    pub turn_state: TurnState,
    /// See [`TurnOutcome`].
    pub turn_outcome: TurnOutcome,
    /// See [`TurnBound`].
    pub turn_bound: TurnBound,
    /// See [`ReasoningEffort`].
    pub reasoning_effort: ReasoningEffort,
    /// See [`ReasoningSource`].
    pub reasoning_source: ReasoningSource,
    /// See [`StructuredOutputMechanism`].
    pub structured_output_mechanism: StructuredOutputMechanism,
    /// See [`crate::event_name::PublicEvent`].
    pub public_event: crate::event_name::PublicEvent,
    /// See [`ApprovalAnswer`].
    pub approval_answer: ApprovalAnswer,
    /// See [`PolicyVerdictSummary`].
    pub policy_verdict: PolicyVerdictSummary,
    /// See [`PolicySource`].
    pub policy_source: PolicySource,
    /// See [`RuleEffect`].
    pub rule_effect: RuleEffect,
    /// See [`RuleStanding`].
    pub rule_standing: RuleStanding,
    /// See [`ApprovalRiskLevel`].
    pub approval_risk: ApprovalRiskLevel,
    /// See [`ScopeAnswer`]: it travels in `memory.scope_question.answered`.
    pub scope_answer: ScopeAnswer,
    /// See [`MemoryOutcome`].
    pub memory_outcome: MemoryOutcome,
    /// See [`MemoryKind`].
    pub memory_kind: MemoryKind,
    /// See [`ContextFragmentKind`]: `context.inspect`.
    pub context_fragment_kind: ContextFragmentKind,
    /// See [`ContextRole`].
    pub context_role: ContextRole,
    /// See [`ContextStanding`].
    pub context_standing: ContextStanding,
    /// See [`ContextClass`].
    pub context_class: ContextClass,
    /// See [`ContextFidelity`].
    pub context_fidelity: ContextFidelity,
    /// See [`ExclusionCoverage`].
    pub exclusion_coverage: ExclusionCoverage,
    /// See [`RecallPathKind`].
    pub recall_path: RecallPathKind,
    /// See [`RecallChannelKind`].
    pub recall_channel: RecallChannelKind,
    /// See [`MemoryVeracity`]: `memory.inspect`.
    pub memory_veracity: MemoryVeracity,
    /// See [`MemoryCurrency`].
    pub memory_currency: MemoryCurrency,
    /// See [`MemoryScopeKind`].
    pub memory_scope_kind: MemoryScopeKind,
    /// See [`EvidenceStanding`].
    pub evidence_standing: EvidenceStanding,
    /// See [`EvidenceRelationKind`].
    pub evidence_relation: EvidenceRelationKind,
    /// See [`MemoryLink`].
    pub memory_link: MemoryLink,
    /// See [`CurationDecision`].
    pub curation_decision: CurationDecision,
    /// See [`MemoryCurator`].
    pub memory_curator: MemoryCurator,
    /// See [`MessageKind`]: it travels in `agent.message.sent`.
    pub message_kind: MessageKind,
    /// See [`MessageUrgency`].
    pub message_urgency: MessageUrgency,
    /// See [`MessageReferenceKind`].
    pub message_reference_kind: MessageReferenceKind,
    /// See [`Verification`]: it travels in `changeset.verified`.
    pub verification: Verification,
    /// See [`ChangesetState`]: `changeset.inspect` and the snapshot.
    pub changeset_state: ChangesetState,
    /// See [`FileChangeState`].
    pub file_change: FileChangeState,
    /// See [`CheckResult`].
    pub check: CheckResult,
    /// See [`ExtensionKind`]: `extension.list` and the extension events.
    pub extension_class: ExtensionKind,
    /// See [`ExtensionOrigin`].
    pub extension_source: ExtensionOrigin,
    /// See [`ExtensionState`].
    pub extension_status: ExtensionState,
    /// See [`IntegrationLink`].
    pub integration_transport: IntegrationLink,
    /// See [`ToolEffect`].
    pub tool_classification: ToolEffect,
    /// See [`RestoreCoverage`]: `session.restore_points` and the restore
    /// point events.
    pub restore_coverage: RestoreCoverage,
    /// See [`RestoreWriter`].
    pub restore_writer: RestoreWriter,
    /// See [`RestoreDisposition`]: `session.undo` and `workspace.restored`.
    pub restore_disposition: RestoreDisposition,
    /// See [`UndoTarget`].
    pub restore_target: UndoTarget,
    /// See [`RestoreState`].
    pub restore_state: RestoreState,
    /// See [`RestoreEntryKind`].
    pub restore_entry_kind: RestoreEntryKind,
    /// See [`NotKeptReason`].
    pub not_kept_reason: NotKeptReason,
    /// See [`ProgramTaskState`]: the snapshot and `program_task.ended`.
    pub program_task_state: ProgramTaskState,
    /// See [`ProgramRoleName`].
    pub program_role: ProgramRoleName,
    /// See [`ProgramPauseName`]: the snapshot and `program_task.paused`.
    pub program_pause: ProgramPauseName,
    /// See [`ProgramGoesOnName`].
    pub program_goes_on: ProgramGoesOnName,
    /// See [`ProgramStepName`]: it travels in `program_task.step.ended`.
    pub program_step: ProgramStepName,
    /// See [`ProgramPlanState`]: it travels in `program_task.planned`.
    pub program_plan_status: ProgramPlanState,
    /// See [`ProgramReached`]: `program_task.tell` and `program_task.resume`.
    pub program_reached: ProgramReached,
    /// See [`SaidTo`]: `session.say`.
    pub said_to: SaidTo,
}

// ── Undo of the main agent's edits ─────────────────────────
//
// What `session.restore_points` and `session.undo` answer with, and the wire
// vocabularies they carry, each a copy of `oath_core::restore`'s converted by
// an exhaustive `From`, as every vocabulary crossing this boundary is. The
// daemon serves both.

/// How much of the folder a restore point holds, as a client is shown it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreCoverage {
    /// Every entry the walk reached, each kept or not kept by rule.
    Whole,
    /// A bound stopped it, or what is ignored could not be judged.
    Partial,
    /// Nothing could be kept: the turn's folder cannot be put back.
    None,
}

impl From<oath_core::restore::RestoreCoverage> for RestoreCoverage {
    fn from(coverage: oath_core::restore::RestoreCoverage) -> Self {
        use oath_core::restore::RestoreCoverage as C;
        match coverage {
            C::Whole => Self::Whole,
            C::Partial => Self::Partial,
            C::None => Self::None,
        }
    }
}

/// Who could have made a change to a path, as a client is shown it.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreWriter {
    /// The session's agent's file tools.
    FileTool,
    /// A change set the session's agent published.
    ChangeSet,
    /// One of the session's processes with the folder writable, or its
    /// kernel while it ran code.
    Process,
    /// A restore's own write.
    Restore,
    /// A change set the person published.
    PersonPublish,
    /// Another session of the host.
    OtherSession,
    /// The host itself, giving back a directory's mode.
    Host,
    /// None of these: the person, or a program outside the host.
    None,
}

impl From<oath_core::restore::ChangeWriter> for RestoreWriter {
    fn from(writer: oath_core::restore::ChangeWriter) -> Self {
        use oath_core::restore::ChangeWriter as W;
        match writer {
            W::FileTool => Self::FileTool,
            W::ChangeSet => Self::ChangeSet,
            W::Process => Self::Process,
            W::Restore => Self::Restore,
            W::PersonPublish => Self::PersonPublish,
            W::OtherSession => Self::OtherSession,
            W::Host => Self::Host,
            W::None => Self::None,
        }
    }
}

/// What a restore does with one path, as a client is shown it.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreDisposition {
    /// Put back as it was before the turn.
    Restore,
    /// As it was before the turn already; nothing written.
    Already,
    /// Changed since the turn left it; left unless the person names it.
    ChangedSince,
    /// Changed during the turn by someone other than the session's agent;
    /// left unless the person names it.
    NotTheAgents,
    /// A classified path or an editor's settings; left unless the person
    /// names it.
    Protected,
    /// Within a nested repository; never written.
    Repository,
    /// Its content was not kept; never written.
    NotKept,
    /// What is there now could not be kept to put back on a redo; left
    /// unless the person names it.
    NotRedoable,
    /// The person named it to be left; never written.
    Left,
    /// A directory the restore would remove or change, holding something
    /// it does not remove: left, with everything under it.
    NotEmptied,
}

impl From<oath_core::restore::RestoreDisposition> for RestoreDisposition {
    fn from(disposition: oath_core::restore::RestoreDisposition) -> Self {
        use oath_core::restore::RestoreDisposition as D;
        match disposition {
            D::Restore => Self::Restore,
            D::Already => Self::Already,
            D::ChangedSince => Self::ChangedSince,
            D::NotTheAgents => Self::NotTheAgents,
            D::Protected => Self::Protected,
            D::Repository => Self::Repository,
            D::NotKept => Self::NotKept,
            D::NotRedoable => Self::NotRedoable,
            D::Left => Self::Left,
            D::NotEmptied => Self::NotEmptied,
        }
    }
}

/// What a restore undoes, as a client names it: one key, `turn`, `before`
/// or `restore`, naming a turn or a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UndoTarget {
    /// Undo this turn, and every later one of the session's history.
    Turn(TurnId),
    /// Go back to before this turn: the same turns, named by the one the
    /// folder and the conversation return to before.
    Before(TurnId),
    /// Redo: put back what this restore undid.
    Restore(oath_core::ids::RestoreId),
}

impl From<oath_core::restore::RestoreTarget> for UndoTarget {
    fn from(target: oath_core::restore::RestoreTarget) -> Self {
        use oath_core::restore::RestoreTarget as T;
        match target {
            T::Turn { turn_id } => Self::Turn(turn_id),
            T::Before { turn_id } => Self::Before(turn_id),
            T::Restore { restore_id } => Self::Restore(restore_id),
        }
    }
}

impl From<UndoTarget> for oath_core::restore::RestoreTarget {
    fn from(target: UndoTarget) -> Self {
        match target {
            UndoTarget::Turn(turn_id) => Self::Turn { turn_id },
            UndoTarget::Before(turn_id) => Self::Before { turn_id },
            UndoTarget::Restore(restore_id) => Self::Restore { restore_id },
        }
    }
}

/// Where a restore is, as a client is shown it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreState {
    /// Under way, or left by a host that stopped; the next start settles it.
    Open,
    /// Being rolled back, or left so by a host that stopped or by an entry
    /// someone made where the rollback must put one back; a start continues
    /// it, and the folder waits on it.
    RollingBack,
    /// The folder put back, and the conversation continued.
    Completed,
    /// Every path it wrote put back, and the conversation as it was.
    RolledBack,
}

impl From<oath_core::restore::RestoreJournalStatus> for RestoreState {
    fn from(status: oath_core::restore::RestoreJournalStatus) -> Self {
        use oath_core::restore::RestoreJournalStatus as S;
        match status {
            S::Open => Self::Open,
            S::RollingBack => Self::RollingBack,
            S::Completed => Self::Completed,
            S::RolledBack => Self::RolledBack,
        }
    }
}

/// What a path is, as a plan shows it.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreEntryKind {
    /// A directory.
    Directory,
    /// A regular file.
    File,
    /// A symbolic link, never followed.
    Link,
    /// A FIFO, a socket, a device, or a name that is not UTF-8.
    Other,
    /// A secret path, whose content is never kept or shown.
    Secret,
}

impl From<oath_core::restore::EntryKind> for RestoreEntryKind {
    fn from(kind: oath_core::restore::EntryKind) -> Self {
        use oath_core::restore::EntryKind as K;
        match kind {
            K::Directory => Self::Directory,
            K::File => Self::File,
            K::Link => Self::Link,
            K::Other => Self::Other,
            K::Secret => Self::Secret,
        }
    }
}

/// Why a path's content was not kept, as a client is shown it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotKeptReason {
    /// Larger than a restore point keeps.
    TooLarge,
    /// A secret path.
    Secret,
    /// What Git ignores, past what a restore point keeps of it.
    Ignored,
    /// The person's `[undo] exclude` leaves it.
    Excluded,
    /// Neither a directory, a file nor a link, or a name the host's own
    /// temporaries use.
    OtherKind,
    /// Its owner cannot read it.
    Unreadable,
    /// It would not hold still while it was read.
    Changing,
    /// Past the walk's bounds.
    PastBound,
    /// Past the folder's bound of present content.
    FolderBound,
    /// The disk was too full.
    DiskFloor,
    /// What is ignored could not be judged.
    IgnoreUnanswered,
}

impl From<oath_core::restore::NotKept> for NotKeptReason {
    fn from(reason: oath_core::restore::NotKept) -> Self {
        use oath_core::restore::NotKept as N;
        match reason {
            N::TooLarge => Self::TooLarge,
            N::Secret => Self::Secret,
            N::Ignored => Self::Ignored,
            N::Excluded => Self::Excluded,
            N::OtherKind => Self::OtherKind,
            N::Unreadable => Self::Unreadable,
            N::Changing => Self::Changing,
            N::PastBound => Self::PastBound,
            N::FolderBound => Self::FolderBound,
            N::DiskFloor => Self::DiskFloor,
            N::IgnoreUnanswered => Self::IgnoreUnanswered,
        }
    }
}

/// A directory a folder's restore points leave out, and the configuration
/// line that would change it: a large ignored one's `include`, or one past a
/// bound's `exclude`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LeftOutDirectory {
    /// The directory, relative to the folder.
    pub path: String,
    /// Why: `IGNORED`, `FOLDER_BOUND` or `PAST_BOUND`.
    pub why: NotKeptReason,
    /// Its entries, as far as they were counted.
    pub entries: u64,
    /// Its bytes, as far as they were counted.
    pub bytes: u64,
    /// The `[undo]` line that would keep or leave it.
    pub line: String,
}

/// One turn of a session's history as `session.restore_points` lists it,
/// newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestorableTurn {
    /// The turn.
    pub turn_id: TurnId,
    /// The session holding it: the session's own, or an ancestor's it
    /// inherited.
    pub session_id: SessionId,
    /// Its position in the history, from 1.
    pub position: u32,
    /// When it began.
    pub began_at: Timestamp,
    /// The first line of the person's message that started it.
    pub first_line: String,
    /// The least its spans' restore points hold.
    pub coverage: RestoreCoverage,
    /// What its spans changed, by kind.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub changed: std::collections::BTreeMap<RestoreEntryKind, u64>,
    /// How many of its operations reached beyond the folder.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub reached_beyond: u32,
    /// The restore that undid it, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone_by: Option<oath_core::ids::RestoreId>,
    /// Whether its restore points expired, so undo no longer reaches it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expired: bool,
}

const fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// One restore of a session, as `session.restore_points` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestoreSummary {
    /// The restore.
    pub restore_id: oath_core::ids::RestoreId,
    /// What it undid.
    pub target: UndoTarget,
    /// Where it is.
    pub status: RestoreState,
    /// The session the conversation continued in, once it completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued_in: Option<SessionId>,
}

/// What `session.restore_points` answers with: a session's history as undo
/// sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestorePointListing {
    /// Whether this host takes restore points at all (`[undo] enabled`).
    pub enabled: bool,
    /// The session's history's turns, its own and those it inherited,
    /// newest first.
    pub turns: Vec<RestorableTurn>,
    /// How many of the history's turns, the oldest, are past the
    /// listing's bound and not listed ([`MAX_LISTING_BYTES`]).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unlisted_turns: u64,
    /// Its restores, newest first.
    pub restores: Vec<RestoreSummary>,
    /// How many of its restores, the oldest, are past the listing's bound
    /// and not listed.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unlisted_restores: u64,
    /// For a session a restore archived, the session that continues it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued_in: Option<SessionId>,
    /// A session on the way to the one that continues it that was deleted,
    /// when one was, so `continued_in` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation_deleted: Option<SessionId>,
    /// The directories its folder's restore points leave out, the largest
    /// first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOutDirectory>,
    /// The earliest position undo reaches back to, absent when it reaches
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reaches_back_to: Option<u32>,
}

impl RestorePointListing {
    /// The newest listed turn no restore undid: what an undo that names no
    /// turn undoes, the shell's `:undo` and an editor's `/undo` reading it as
    /// `oath session undo` does.
    #[must_use]
    pub fn latest_turn(&self) -> Option<&RestorableTurn> {
        self.turns.iter().find(|turn| turn.undone_by.is_none())
    }

    /// The turn a person names ("a turn is named by its identity or its
    /// position in the history"): its identity, listed or not, which the host's
    /// plan judges; or its position, or `#12`, among the listed turns. `None`
    /// for words that name neither.
    #[must_use]
    pub fn turn_named(&self, name: &str) -> Option<TurnId> {
        let name = name.trim();
        if let Ok(turn) = name.parse::<TurnId>() {
            return Some(turn);
        }
        let position: u32 = name.strip_prefix('#').unwrap_or(name).parse().ok()?;
        self.turns
            .iter()
            .find(|turn| turn.position == position)
            .map(|turn| turn.turn_id)
    }

    /// The newest completed undo whose conversation continues in `session`
    /// and that no completed redo has put back: what a redo that names no
    /// restore redoes, asked of `session`, the fork.
    #[must_use]
    pub fn latest_undo(&self, session: SessionId) -> Option<oath_core::ids::RestoreId> {
        let redone: Vec<oath_core::ids::RestoreId> = self
            .restores
            .iter()
            .filter(|restore| restore.status == RestoreState::Completed)
            .filter_map(|restore| match restore.target {
                UndoTarget::Restore(undone) => Some(undone),
                UndoTarget::Turn(_) | UndoTarget::Before(_) => None,
            })
            .collect();
        self.restores
            .iter()
            .find(|restore| {
                !matches!(restore.target, UndoTarget::Restore(_))
                    && restore.status == RestoreState::Completed
                    && restore.continued_in == Some(session)
                    && !redone.contains(&restore.restore_id)
            })
            .map(|restore| restore.restore_id)
    }
}

/// One entry as a plan shows it: what a person compares, never a file's
/// identity on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestoreEntry {
    /// What it is.
    pub kind: RestoreEntryKind,
    /// Its permission bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// A file's size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A file's content digest, never a secret's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// A link's target, never followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

/// One path of a plan: what the restore would do with it and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestorePlanEntry {
    /// The path, relative to the folder.
    pub path: String,
    /// What the restore does with it.
    pub disposition: RestoreDisposition,
    /// Who could have made the change that leaves it, for `NOT_THE_AGENTS`,
    /// or that a process of the session ran writable, for a residual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<RestoreWriter>,
    /// What is there now; absent when nothing is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<RestoreEntry>,
    /// What it would be given; absent when the restore removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub becomes: Option<RestoreEntry>,
    /// Why its content was not kept, for `NOT_KEPT` and `NOT_REDOABLE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_kept: Option<NotKeptReason>,
    /// Whether it is a project instruction file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub instruction: bool,
    /// What the person is told of it besides: the gap between two spans, a
    /// nested repository's working files coming back without their `.git`,
    /// a hard link it will no longer share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// An operation of the undone turns whose effect reached beyond the folder,
/// which no restore undoes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UndoneOperation {
    /// The operation.
    pub operation_id: oath_core::ids::OperationId,
    /// Its tool.
    pub tool: String,
    /// The capability it ran under.
    pub capability: String,
}

/// What the archive of the session undone ends, each by its identity and
/// the tool call that started it, never its command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ArchiveEnding {
    /// A background process.
    Process {
        /// The process.
        process_id: oath_core::ids::ProcessId,
        /// The tool call that started it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<oath_core::ids::OperationId>,
    },
    /// The session's Python kernel, saved first.
    Kernel {
        /// The kernel.
        kernel_id: oath_core::ids::KernelId,
    },
    /// A local server.
    Server {
        /// The server, by its integration.
        integration_id: oath_core::ids::ExtensionId,
    },
    /// A remote task, asked to cancel.
    RemoteTask {
        /// The remote task.
        remote_task_id: oath_core::ids::RemoteTaskId,
        /// The tool call that delegated it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<oath_core::ids::OperationId>,
    },
    /// A program agent's task, its program ended.
    ProgramTask {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// The tool call that delegated it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<oath_core::ids::OperationId>,
    },
}

/// Another process still running with the folder writable, which the
/// archive does not end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WritableProcess {
    /// The process.
    pub process_id: oath_core::ids::ProcessId,
    /// The session it is of.
    pub session_id: SessionId,
}

/// What `session.undo` answers a preview with: what a restore would do,
/// leave and ask, made only at its `digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestorePlan {
    /// The digest a restore of this plan is made at.
    pub digest: String,
    /// What it undoes.
    pub target: UndoTarget,
    /// The checkpoint the conversation forks from; absent for a redo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<oath_core::ids::CheckpointId>,
    /// The session holding that checkpoint: this one, or the ancestor whose
    /// turn it inherited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forks_from: Option<SessionId>,
    /// The turn the conversation and the folder go back to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns_before: Option<TurnId>,
    /// Its paths, listed to a bound of the answer.
    pub entries: Vec<RestorePlanEntry>,
    /// How many paths are past the bound and not listed; the digest covers
    /// them all.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unlisted: u64,
    /// How many paths each disposition takes, over every path.
    pub counts: std::collections::BTreeMap<RestoreDisposition, u64>,
    /// The project instruction files it writes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instruction_files: Vec<String>,
    /// What it cannot undo: the undone turns' operations that reached
    /// beyond the folder, to a bound.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cannot_undo: Vec<UndoneOperation>,
    /// How many more there were than are named.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cannot_undo_unnamed: u64,
    /// What the archive ends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ending: Vec<ArchiveEnding>,
    /// Every other process still running with the folder writable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<WritableProcess>,
    /// Every other session whose turn ran in the folder during an undone
    /// turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlapped: Vec<SessionId>,
    /// The folder's filesystem, by the type the kernel names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    /// Whether that filesystem may refuse a restore.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub may_be_refused: bool,
    /// The unified difference of the text files it would write, when
    /// asked, to a bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    /// How many bytes of the difference are past the bound.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub diff_omitted: u64,
    /// What the person is told plainly before they choose.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// The most bytes of a plan's entries `session.undo`'s answer lists, the
/// rest counted in [`RestorePlan::unlisted`].
///
/// **Provisional**, number: an answer is one frame,
/// [`crate::transport::MAX_FRAME_BYTES`], 1 MiB, and the rest of the frame
/// holds the plan's other parts; the digest covers every path, listed or not.
pub const MAX_PLAN_ENTRY_BYTES: usize = 768 * 1024;

/// The most bytes of turns and restores `session.restore_points`' answer
/// lists, newest first, the rest counted in
/// [`RestorePointListing::unlisted_turns`] and
/// [`RestorePointListing::unlisted_restores`].
///
/// **Provisional**, a plan's bound for the same reason: an answer is one
/// frame, [`crate::transport::MAX_FRAME_BYTES`], 1 MiB, the rest of it
/// holding the listing's other parts, and a history of thousands of turns
/// would not fit it whole; the newest are the ones a person undoes.
pub const MAX_LISTING_BYTES: usize = 768 * 1024;

impl From<&oath_core::restore::EntryState> for RestoreEntry {
    /// What a person is shown of an entry: never a file's identity on disk,
    /// and never a secret's digest, which no entry holds.
    fn from(entry: &oath_core::restore::EntryState) -> Self {
        Self {
            kind: entry.kind.into(),
            mode: entry.mode,
            size: entry.size,
            digest: entry.digest.as_ref().map(ToString::to_string),
            link_target: entry.link_target.clone(),
        }
    }
}

impl From<&oath_core::restore::PlanEntry> for RestorePlanEntry {
    fn from(entry: &oath_core::restore::PlanEntry) -> Self {
        Self {
            path: entry.path.clone(),
            disposition: entry.disposition.into(),
            writer: entry.writer.map(Into::into),
            now: entry.now.as_ref().map(Into::into),
            becomes: entry.becomes.as_ref().map(Into::into),
            not_kept: entry.not_kept.map(Into::into),
            instruction: entry.instruction,
            note: entry.note.clone(),
        }
    }
}

impl From<&oath_core::restore::ArchiveEnding> for ArchiveEnding {
    fn from(ending: &oath_core::restore::ArchiveEnding) -> Self {
        use oath_core::restore::ArchiveEnding as E;
        match *ending {
            E::Process {
                process_id,
                operation_id,
            } => Self::Process {
                process_id,
                operation_id,
            },
            E::Kernel { kernel_id } => Self::Kernel { kernel_id },
            E::Server { integration_id } => Self::Server { integration_id },
            E::RemoteTask {
                remote_task_id,
                operation_id,
            } => Self::RemoteTask {
                remote_task_id,
                operation_id,
            },
            E::ProgramTask {
                program_task_id,
                operation_id,
            } => Self::ProgramTask {
                program_task_id,
                operation_id,
            },
        }
    }
}

impl From<&oath_core::restore::RestorePlan> for RestorePlan {
    /// The plan as `session.undo`'s preview answers with it: its entries listed
    /// until they reach [`MAX_PLAN_ENTRY_BYTES`] and the rest counted, each
    /// disposition counted over every path.
    fn from(plan: &oath_core::restore::RestorePlan) -> Self {
        let mut entries = Vec::new();
        let mut spent = 0usize;
        let mut unlisted = 0u64;
        for entry in &plan.entries {
            let shown = RestorePlanEntry::from(entry);
            // Each entry's bytes as the answer carries it, and its comma.
            let bytes = serde_json::to_vec(&shown).map_or(usize::MAX, |bytes| bytes.len() + 1);
            if unlisted == 0 && spent.saturating_add(bytes) <= MAX_PLAN_ENTRY_BYTES {
                spent += bytes;
                entries.push(shown);
            } else {
                unlisted += 1;
            }
        }
        Self {
            digest: plan.digest.to_string(),
            target: plan.target.into(),
            checkpoint_id: plan.checkpoint_id,
            forks_from: plan.forks_from,
            returns_before: plan.returns_before,
            entries,
            unlisted,
            counts: plan
                .counts()
                .into_iter()
                .map(|(disposition, count)| (disposition.into(), count))
                .collect(),
            instruction_files: plan
                .instruction_files()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            cannot_undo: plan
                .cannot_undo
                .iter()
                .map(|operation| UndoneOperation {
                    operation_id: operation.operation_id,
                    tool: operation.tool.clone(),
                    capability: operation.capability.clone(),
                })
                .collect(),
            cannot_undo_unnamed: plan.cannot_undo_unnamed,
            ending: plan.ending.iter().map(Into::into).collect(),
            processes: plan
                .processes
                .iter()
                .map(|process| WritableProcess {
                    process_id: process.process_id,
                    session_id: process.session_id,
                })
                .collect(),
            overlapped: plan.overlapped.clone(),
            filesystem: plan.filesystem.clone(),
            may_be_refused: plan.may_be_refused,
            diff: plan.diff.clone(),
            diff_omitted: plan.diff_omitted,
            notes: plan.notes.clone(),
        }
    }
}

/// What `session.undo` answers a restore made at a plan's digest with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RestoreOutcome {
    /// The restore.
    pub restore_id: oath_core::ids::RestoreId,
    /// Where it is.
    pub status: RestoreState,
    /// How many paths each disposition took.
    pub counts: std::collections::BTreeMap<RestoreDisposition, u64>,
    /// The session the conversation continues in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued_in: Option<SessionId>,
    /// For a restore rolled back, the first path found changed, where one
    /// was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// For a restore that did not complete, why: the host's words for its
    /// rollback, or what it waits for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Which configuration a file belongs to, as the wire describes it. A
/// deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfigLayer {
    /// The system's, `/etc/oath`.
    System,
    /// The person's, `$XDG_CONFIG_HOME/oath`.
    Person,
    /// A project's, `.oath/` in its folder.
    Project,
}

impl From<oath_core::config_error::ConfigLayer> for ConfigLayer {
    fn from(layer: oath_core::config_error::ConfigLayer) -> Self {
        use oath_core::config_error::ConfigLayer as L;
        match layer {
            L::System => Self::System,
            L::Person => Self::Person,
            L::Project => Self::Project,
        }
    }
}

/// What kind of wrong a configuration file's refusal names, as the wire
/// describes it. A deliberate copy, for the reason given on [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfigErrorKind {
    /// Not TOML, or not UTF-8.
    Syntax,
    /// A key the reader does not read.
    UnknownKey,
    /// A value of another type than its key takes.
    WrongType,
    /// A value its key does not take.
    InvalidValue,
    /// Larger than its reader reads.
    TooLarge,
    /// No `schema_version`, or one this build does not read.
    Version,
    /// What cannot both hold.
    Conflict,
}

impl From<oath_core::config_error::ConfigErrorKind> for ConfigErrorKind {
    fn from(kind: oath_core::config_error::ConfigErrorKind) -> Self {
        use oath_core::config_error::ConfigErrorKind as K;
        match kind {
            K::Syntax => Self::Syntax,
            K::UnknownKey => Self::UnknownKey,
            K::WrongType => Self::WrongType,
            K::InvalidValue => Self::InvalidValue,
            K::TooLarge => Self::TooLarge,
            K::Version => Self::Version,
            K::Conflict => Self::Conflict,
        }
    }
}

/// A configuration file's refusal, as `config.inspect` shows it: where, what
/// kind, why, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigErrorSummary {
    /// The line, from 1, where it has a place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// The column, from 1, where it has a place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    /// The key's dotted path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// What kind of wrong.
    pub kind: ConfigErrorKind,
    /// Why.
    pub message: String,
    /// For an unknown key, the nearest known one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearest: Option<String>,
    /// The whole refusal as a person reads it:
    /// `<path>:<line>:<column>: <key>: <message>`.
    pub shown: String,
}

impl From<&oath_core::config_error::ConfigError> for ConfigErrorSummary {
    fn from(error: &oath_core::config_error::ConfigError) -> Self {
        Self {
            line: error.line,
            column: error.column,
            key: error.key.clone(),
            kind: error.kind.into(),
            message: error.message.clone(),
            nearest: error.nearest.clone(),
            shown: error.to_string(),
        }
    }
}

/// Which configuration file a looked-for file is: a wire vocabulary of the
/// protocol's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfigFileKind {
    /// A `config.toml`.
    Config,
    /// A `models.toml`.
    Models,
    /// A `credentials.toml`.
    Credentials,
    /// A `harness.toml`.
    Harness,
    /// An `eval.toml`.
    Eval,
    /// A policy file.
    Policy,
    /// An agent profile.
    Profile,
    /// An integration's configuration.
    Integration,
    /// A runtime plugin's `plugin.toml`.
    Plugin,
    /// `plugins.toml`.
    Plugins,
}

/// What became of a looked-for configuration file: a wire vocabulary of the
/// protocol's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfigFileState {
    /// Read.
    Found,
    /// Not there.
    Absent,
    /// Set aside, or refused, with its reason.
    SetAside,
}

/// One configuration file the host looked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigFileEntry {
    /// Its absolute path.
    pub path: String,
    /// Whose.
    pub layer: ConfigLayer,
    /// Which file.
    pub kind: ConfigFileKind,
    /// What became of it.
    pub state: ConfigFileState,
    /// Why it was set aside, or what it warned of.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ConfigErrorSummary>,
    /// Whether what it holds refuses a host's start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refuses_start: bool,
    /// Its digest, of its bytes, where they could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Whether it changed, appeared or disappeared since the host read it:
    /// `config.reload` takes it up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub changed: bool,
}

/// One thing a configuration file says that the host does not hold: what
/// `config.reload` would take up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigDifference {
    /// The file.
    pub path: String,
    /// The key, `turn.max_cost`; empty where it is of the file whole.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// What the host holds of it; absent where it holds nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<String>,
    /// What the file says now; absent where it says nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    /// Whether a flag the host was started with decides it, whatever the file
    /// says.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overridden: bool,
}

/// `daemon.configuration_changed`'s body: the configuration files a serving
/// daemon holds that changed, appeared or disappeared since, each
/// as `config.inspect` lists it, and whether its own executable on disk was
/// replaced. A transient notice, as `daemon.stopping` is, sent to every
/// attached client once per change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigurationChanged {
    /// Each file changed since it was read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ConfigFileEntry>,
    /// Whether the oath on disk is no longer the one running.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable_replaced: bool,
    /// What applies it: `oath config reload`, or `oath daemon restart` for
    /// another oath.
    pub restart: String,
    /// Whether the files named were taken up since: the host holds what they
    /// say, and nothing of them waits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub taken: bool,
}

/// Where a value came from, order: a wire vocabulary of the protocol's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ValueSource {
    /// Compiled into this build.
    Default,
    /// The system's file.
    System,
    /// The person's file.
    Person,
    /// The host's command line.
    Flag,
}

/// One layer's word on a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigValueLayer {
    /// Which layer.
    pub source: ValueSource,
    /// What it set.
    pub value: serde_json::Value,
}

/// One ordinary value in effect, and every layer that set it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigValueEntry {
    /// Its dotted key, `memory.curator`.
    pub key: String,
    /// What is in effect: the last layer's.
    pub effective: serde_json::Value,
    /// Each layer that set it, in order.
    pub layers: Vec<ConfigValueLayer>,
}

/// The directories a host uses, and the daemon's log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigDirectories {
    /// The system's configuration directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_system: Option<String>,
    /// The person's configuration directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_person: Option<String>,
    /// Where the store and its artifacts are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Where the host's state is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The host's runtime directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// The client socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// The cache directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<String>,
    /// The daemon's log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}
