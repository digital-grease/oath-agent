//! Tasks, task state, constraints, and plans.
//!
//! Three things are kept apart:
//!
//! * [`Task`], the durable responsibility **contract**: what was assigned and
//!   what counts as done;
//! * [`TaskState`], mutable **execution progress** against that contract;
//! * agent working memory, private and volatile cognition, which lives
//!   elsewhere and may reference but never override either.
//!
//! The split follows the lifetimes. A contract changes rarely, deliberately, and
//! with authority behind it; execution state changes constantly and
//! mechanically. Merging them would make "did the agent move the goalposts?"
//! unanswerable from the record.
//!
//! Plans and constraints with operational significance have structured representation
//! **outside** raw chat history, so compaction cannot destroy them.

use serde::{Deserialize, Serialize};

use crate::authority::EvidenceAuthority;
use crate::capability::{Capability, ResourceScope};
use crate::context::ContextAuthority;
use crate::ids::{
    AgentId, AgentResultId, ArtifactId, BudgetId, ChangeSetId, EventId, SessionId,
    TaskConstraintId, TaskId,
};
use crate::time::Timestamp;
use crate::workspace::WorkspaceMode;

/// A durable responsibility contract.
///
/// Tasks form a tree independent from the transcript, and a child task may
/// outlive the model invocation that created it.
///
/// `Task` carries **no lifecycle status**. Status lives in [`TaskState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Task {
    /// Stable identity.
    pub id: TaskId,
    /// The session this task belongs to.
    pub session_id: SessionId,
    /// The parent task, for delegated work.
    pub parent_task_id: Option<TaskId>,
    /// The agent currently responsible.
    pub assigned_agent_id: Option<AgentId>,

    /// What the task is for.
    pub objective: String,
    /// What the task must produce.
    pub deliverable: Option<String>,
    /// How completion is judged.
    pub success_criteria: Vec<String>,
    /// Contractual restrictions present at assignment or amendment, each
    /// with where it came from.
    ///
    /// Distinct from [`TaskConstraint`], which is discovered at runtime: a
    /// capability denial adds a constraint, it does not rewrite the contract.
    pub initial_constraints: Vec<ContractConstraint>,

    /// What the contract offers the context beyond the task itself. Empty for a
    /// root task.
    #[serde(default)]
    pub context_spec: ContextSpec,
    /// The authority the contract asked for. A record of the request, never
    /// consulted to authorize.
    #[serde(default)]
    pub capability_request: Vec<RequestedCapability>,
    /// How the task works against its workspace.
    #[serde(default)]
    pub workspace_spec: WorkspaceSpec,

    /// The resource allocation the contract carries.
    pub budget_id: Option<BudgetId>,
    /// The schema a deliverable must satisfy, as JSON Schema.
    pub result_schema: Option<serde_json::Value>,

    /// Incremented by a contract amendment, never by a state update.
    pub contract_version: u64,
    /// When the task was created.
    pub created_at: Timestamp,
    /// When the contract was last amended.
    pub amended_at: Option<Timestamp>,
    /// The task this one continues: a lost child's, which its parent
    /// restarted as this one. Absent on every task that continues none, and on
    /// every one written before this field existed.
    #[serde(default)]
    pub continues_task_id: Option<TaskId>,
    /// The task this one was forked from: the parent session's root task,
    /// whose contract a fork copies with a new identity. Not
    /// [`Self::continues_task_id`], which a restart's chain counts along.
    /// Absent on every task no fork made, and on every one written before this
    /// field existed.
    #[serde(default)]
    pub forked_from_task_id: Option<TaskId>,
}

/// What a delegation offers a child's context beyond its own task.
///
/// It offers; it does not authorize. A child reads an offered file only
/// through a grant it holds.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextSpec {
    /// Workspace paths, offered as fragments read from the child's view.
    #[serde(default)]
    pub files: Vec<String>,
    /// Artifacts, offered as pointers.
    #[serde(default)]
    pub artifacts: Vec<ArtifactId>,
    /// The parent's constraints the child is bound by. Their words are copied
    /// into the child's `initial_constraints`; these keep their identities.
    #[serde(default)]
    pub inherited_constraint_ids: Vec<TaskConstraintId>,
    /// What the delegation hands on from the parent's other children.
    #[serde(default)]
    pub inputs: Vec<ContextInput>,
    /// How much of a handed-on result's reasoning the child sees.
    #[serde(default)]
    pub sibling_reasoning: SiblingReasoning,
    /// The declarative skills the delegation hands the child, by name, each
    /// one its parent may use, activated in the child from its first call. At
    /// most [`MAX_HANDED_SKILLS`]. Absent from a spec that hands none, and from
    /// every one written before skills could be handed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<String>,
    /// The MCP tools and executable skill exports the delegation hands the
    /// child, by local name (`mcp.<integration>.<tool>`,
    /// `skill.<skill>.<export>`), each one its parent may use, offered to
    /// the child as if selected. At most the harness policy's
    /// `max_selected_tools`. Absent from a spec that hands none, and from every
    /// one written before tools could be handed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
}

/// The most declarative skills a delegation hands a child.
///
/// **Provisional**: eight, room for the few a task is about, each one's body
/// compiled in full into every one of the child's calls.
pub const MAX_HANDED_SKILLS: usize = 8;

impl ContextSpec {
    /// Whether it offers nothing, as a root task's does. A policy with
    /// nothing to apply to offers nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.artifacts.is_empty()
            && self.inherited_constraint_ids.is_empty()
            && self.inputs.is_empty()
            && self.skills.is_empty()
            && self.tools.is_empty()
    }

    /// Refuse a hand-over a delegation may not make: more than
    /// [`MAX_HANDED_SKILLS`] skills or `max_tools` tools, a skill's name the
    /// Agent Skills format does not allow, a tool's name that is neither an MCP
    /// tool's nor an executable skill export's local name, or one named twice.
    /// Whether each is one the parent may use is the delegation's to decide,
    /// against what the session holds; this is the record's own shape.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate_handed(&self, max_tools: usize) -> Result<(), crate::error::DomainError> {
        let malformed = |reason| {
            Err(crate::error::DomainError::Malformed {
                field: "context_spec",
                reason,
            })
        };
        if self.skills.len() > MAX_HANDED_SKILLS {
            return malformed("a delegation hands at most eight skills");
        }
        if self.tools.len() > max_tools {
            return malformed("a delegation hands at most the harness policy's selected tools");
        }
        if !self
            .skills
            .iter()
            .all(|skill| crate::extension::valid_skill_name(skill))
        {
            return malformed("a handed skill is named as the Agent Skills format allows");
        }
        if !self.tools.iter().all(|tool| is_handed_tool_name(tool)) {
            return malformed(
                "a handed tool is an MCP tool's or an executable skill export's local name",
            );
        }
        let distinct = |names: &[String]| {
            names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == names.len()
        };
        if !distinct(&self.skills) || !distinct(&self.tools) {
            return malformed("a delegation hands each skill and each tool once");
        }
        Ok(())
    }

    /// The change sets it hands on.
    pub fn changesets(&self) -> impl Iterator<Item = ChangeSetId> + '_ {
        self.inputs.iter().filter_map(|input| match input {
            ContextInput::Changeset(id) => Some(*id),
            ContextInput::Result(_) => None,
        })
    }

    /// The results it hands on.
    pub fn results(&self) -> impl Iterator<Item = AgentResultId> + '_ {
        self.inputs.iter().filter_map(|input| match input {
            ContextInput::Result(id) => Some(*id),
            ContextInput::Changeset(_) => None,
        })
    }
}

/// Whether `name` is a local name a delegation may hand a child: an MCP
/// tool's, `mcp.<integration>.<tool>`, or an executable skill export's,
/// `skill.<skill>.<export>`, each segment as [`crate::extension::name_segment`]
/// writes it, at most [`crate::extension::MAX_LOCAL_NAME`] characters.
fn is_handed_tool_name(name: &str) -> bool {
    let mut parts = name.split('.');
    let (Some(family), Some(first), Some(second), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let segment = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    matches!(family, "mcp" | "skill")
        && segment(first)
        && segment(second)
        && name.len() <= crate::extension::MAX_LOCAL_NAME
}

/// One thing a delegation hands on from an ended sibling: a kind and an
/// identity. Closed kinds: `RESULT`, `CHANGESET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", content = "id", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextInput {
    /// The result of an ended child of the same parent.
    Result(AgentResultId),
    /// A change set one of them made.
    Changeset(ChangeSetId),
}

/// How much of a handed-on result's reasoning a child sees. Closed.
///
/// `Ord` places the most shown greatest.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SiblingReasoning {
    /// Its change sets' file lists and diffs and its `exec` outputs, as
    /// primary evidence; never its summary, findings, transcript or notes.
    /// The only policy a verifier is given.
    Hidden,
    /// As hidden, and its summary. The default for every other profile.
    #[default]
    Summary,
    /// As hidden, and the whole result.
    Full,
}

/// How a task works against its workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceSpec {
    /// `LIVE_RW` for a root task; for a delegated one, its profile's: an
    /// explorer's `SNAPSHOT_RO`, an implementer's `OVERLAY_RW`, a verifier's
    /// `EPHEMERAL`.
    pub mode: WorkspaceMode,
}

impl Default for WorkspaceSpec {
    /// A root task's: the live workspace.
    fn default() -> Self {
        Self {
            mode: WorkspaceMode::LiveRw,
        }
    }
}

/// One entry of a task's capability request.
///
/// What was asked, kept as part of the contract. In-flight capability request
/// is a different thing and is not durable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RequestedCapability {
    /// The capability asked for.
    pub capability: Capability,
    /// What it should apply to, when the request named it.
    #[serde(default)]
    pub resource_scope: Option<ResourceScope>,
}

impl Task {
    /// Whether `other` differs from this task in a way that requires a contract
    /// amendment rather than an ordinary update.
    ///
    /// A material change to the objective, deliverable, success criteria or
    /// contractual constraints, their words or their origins, increments
    /// `contract_version` and stamps `amended_at`. A model-produced task-state
    /// proposal cannot perform one.
    #[must_use]
    pub fn is_contract_change(&self, other: &Self) -> bool {
        self.objective != other.objective
            || self.deliverable != other.deliverable
            || self.success_criteria != other.success_criteria
            || self.initial_constraints != other.initial_constraints
    }

    /// The words of the contract's terms, in order, for every reader that
    /// wants only the words: `task.inspect`'s and `agent.inspect`'s
    /// `constraints`, `oath.task.current()` and `oath task show`.
    #[must_use]
    pub fn constraint_words(&self) -> Vec<String> {
        self.initial_constraints
            .iter()
            .map(|term| term.text.clone())
            .collect()
    }
}

/// One term of a task's contract: its words, and where they came from.
///
/// The origin is set by the host when it writes the term, from the act that
/// wrote it, and never read back from the words: no tool, SDK method or
/// delegation writes a contract term, so nothing the agent writes reaches
/// the person's standing. A term with no origin, such as one written before
/// origins were recorded that migration 0040 could not attribute, stands
/// where every term stood until then, at `ACTIVE_TASK_STATE`: it fails
/// closed.
///
/// Serialized as an object, `text` and `origin` when known. A bare string,
/// the form every task, checkpoint artifact and evaluation copy written
/// before origins were recorded holds, reads as a term with no origin.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContractConstraint {
    /// The term's words.
    pub text: String,
    /// Where it came from; absent when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<ConstraintOrigin>,
}

impl ContractConstraint {
    /// A term whose origin the host recorded at the act that wrote it.
    #[must_use]
    pub fn new(text: impl Into<String>, origin: ConstraintOrigin) -> Self {
        Self {
            text: text.into(),
            origin: Some(origin),
        }
    }

    /// A term whose origin is not known, standing where every term stood
    /// before origins were recorded.
    #[must_use]
    pub fn unattributed(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            origin: None,
        }
    }

    /// Whether the term is the person's: one they gave when the task was
    /// created, or one they refused when asked, carried as the host copied
    /// it.
    #[must_use]
    pub fn is_persons(&self) -> bool {
        self.origin.is_some_and(ConstraintOrigin::is_persons)
    }

    /// The standing the term is compiled at: the person's own,
    /// [`ContextAuthority::UserConstraint`], for a person's term or refusal,
    /// and [`ContextAuthority::ActiveTaskState`] for a policy's refusal and for
    /// a term whose origin is not known.
    #[must_use]
    pub fn standing(&self) -> ContextAuthority {
        self.origin.map_or(
            ContextAuthority::ActiveTaskState,
            ConstraintOrigin::standing,
        )
    }
}

/// A term written without an origin: its words alone, standing where every
/// term stood before origins were recorded. A writer that knows where a term
/// came from uses [`ContractConstraint::new`].
impl From<&str> for ContractConstraint {
    fn from(text: &str) -> Self {
        Self::unattributed(text)
    }
}

/// As `From<&str>`: a term with no origin.
impl From<String> for ContractConstraint {
    fn from(text: String) -> Self {
        Self::unattributed(text)
    }
}

impl<'de> Deserialize<'de> for ContractConstraint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The two forms a stored term takes: an object, or a bare string as
        /// one written before origins were recorded holds.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Words(String),
            Term {
                text: String,
                #[serde(default)]
                origin: Option<ConstraintOrigin>,
            },
        }
        Ok(match Stored::deserialize(deserializer)? {
            Stored::Words(text) => Self::unattributed(text),
            Stored::Term { text, origin } => Self { text, origin },
        })
    }
}

/// Where a contract term came from. Closed.
///
/// Decided by provenance, never by a term's words: the host sets it at the
/// act that wrote the term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConstraintOrigin {
    /// A term a person gave when the task was created, or its words the
    /// host carried into a child's, a fork's or a restart's contract.
    Person,
    /// A refusal a person gave when asked, a `USER_EXPLICIT`
    /// [`TaskConstraint`] whose source is their `approval.denied`, as the
    /// host carried its words into another contract.
    PersonRefusal,
    /// A refusal a policy rule made, a `TOOL_DIRECT_OBSERVATION`
    /// [`TaskConstraint`], as the host carried its words into another
    /// contract. Enforced by the broker whatever its standing, and never
    /// raised with the person's: a rule may be a trusted project's.
    PolicyRefusal,
}

impl ConstraintOrigin {
    /// Every origin, in declaration order.
    pub const ALL: &'static [Self] = &[Self::Person, Self::PersonRefusal, Self::PolicyRefusal];

    /// Whether a term of this origin is the person's.
    #[must_use]
    pub const fn is_persons(self) -> bool {
        matches!(self, Self::Person | Self::PersonRefusal)
    }

    /// The standing a term of this origin is compiled at.
    #[must_use]
    pub const fn standing(self) -> ContextAuthority {
        match self {
            Self::Person | Self::PersonRefusal => ContextAuthority::UserConstraint,
            Self::PolicyRefusal => ContextAuthority::ActiveTaskState,
        }
    }
}

/// Lifecycle of a task's execution. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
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

impl TaskStatus {
    /// Whether the task has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Every status, for exhaustive storage-vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Created,
            Self::Queued,
            Self::Assigned,
            Self::Running,
            Self::Waiting,
            Self::Blocked,
            Self::Completed,
            Self::Failed,
            Self::Cancelled,
        ]
    }
}

/// Shared, durable coordination truth for one task's execution progress.
///
/// Exactly one per [`Task`], keyed by `task_id`. Its `version` is optimistic
/// concurrency for this record and is independent of
/// [`Task::contract_version`].
///
/// It must not duplicate the objective, the deliverable, the full plan, or
/// contractual constraint text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskState {
    /// The task this is the state of.
    pub task_id: TaskId,
    /// Optimistic concurrency version.
    pub version: u64,
    /// Where execution has reached.
    pub status: TaskStatus,

    /// The plan currently in force, by identity rather than embedded.
    ///
    /// [`TaskPlan`] is a standalone versioned object with one home; a second,
    /// independently shaped plan here is exactly the drift that one home
    /// prevents.
    pub current_plan_ref: Option<TaskPlanRef>,
    /// Runtime constraints currently binding.
    pub active_constraint_ids: Vec<TaskConstraintId>,

    /// Work finished.
    pub completed: Vec<String>,
    /// Work in progress.
    pub current: Vec<String>,
    /// Work that cannot proceed.
    pub blocked: Vec<String>,

    /// Files the task is working against.
    pub active_files: Vec<String>,
    /// Symbols the task is working against.
    pub active_symbols: Vec<String>,
    /// Artifacts the task is working against.
    pub active_artifacts: Vec<ArtifactId>,

    /// Questions that affect the task and are not yet answered.
    pub unresolved: Vec<String>,

    /// The artifact holding the structured value that satisfied the
    /// contract's `result_schema`.
    ///
    /// Set by the host, after validating the value, and never by a model's
    /// proposal. Setting it completes nothing: a task completes through a
    /// validated status change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deliverable_ref: Option<ArtifactId>,

    /// When the state last changed.
    pub updated_at: Timestamp,
    /// The events that produced this state.
    pub source_events: Vec<EventId>,
    // A task's shared hypotheses, decisions and verification state are not
    // held yet: their shapes are left to the code that will consume them.
    // They are absent rather than stubbed so nothing starts depending on a
    // guess.
}

impl TaskState {
    /// The state a task starts in.
    #[must_use]
    pub fn initial(task_id: TaskId, now: Timestamp) -> Self {
        Self {
            task_id,
            version: 1,
            status: TaskStatus::Created,
            current_plan_ref: None,
            active_constraint_ids: Vec::new(),
            completed: Vec::new(),
            current: Vec::new(),
            blocked: Vec::new(),
            active_files: Vec::new(),
            active_symbols: Vec::new(),
            active_artifacts: Vec::new(),
            unresolved: Vec::new(),
            deliverable_ref: None,
            updated_at: now,
            source_events: Vec::new(),
        }
    }

    /// Which coordination fields differ between this state and `next`.
    ///
    /// The answer the `task.state.updated` payload carries. Bookkeeping fields
    /// — `task_id`, `version`, `updated_at`, `source_events` — are excluded
    /// deliberately: they change on every update and so say nothing.
    ///
    /// Returned in [`TaskStateField::all`] order, so the same pair of states
    /// always produces the same list.
    #[must_use]
    pub fn changed_fields(&self, next: &Self) -> Vec<TaskStateField> {
        TaskStateField::all()
            .iter()
            .copied()
            .filter(|field| match field {
                TaskStateField::Status => self.status != next.status,
                TaskStateField::CurrentPlanRef => self.current_plan_ref != next.current_plan_ref,
                TaskStateField::ActiveConstraintIds => {
                    self.active_constraint_ids != next.active_constraint_ids
                }
                TaskStateField::Completed => self.completed != next.completed,
                TaskStateField::Current => self.current != next.current,
                TaskStateField::Blocked => self.blocked != next.blocked,
                TaskStateField::ActiveFiles => self.active_files != next.active_files,
                TaskStateField::ActiveSymbols => self.active_symbols != next.active_symbols,
                TaskStateField::ActiveArtifacts => self.active_artifacts != next.active_artifacts,
                TaskStateField::Unresolved => self.unresolved != next.unresolved,
                TaskStateField::DeliverableRef => self.deliverable_ref != next.deliverable_ref,
            })
            .collect()
    }
}

/// One mutable coordination field of a [`TaskState`].
///
/// Closed. Every execution-state change goes through one event,
/// `task.state.updated`, so the payload has to say *what* changed; this is the
/// vocabulary it says it in.
///
/// No contract-owned field appears here, and none can: [`TaskState`] does not
/// have one to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStateField {
    /// [`TaskState::status`].
    Status,
    /// [`TaskState::current_plan_ref`].
    CurrentPlanRef,
    /// [`TaskState::active_constraint_ids`].
    ActiveConstraintIds,
    /// [`TaskState::completed`].
    Completed,
    /// [`TaskState::current`].
    Current,
    /// [`TaskState::blocked`].
    Blocked,
    /// [`TaskState::active_files`].
    ActiveFiles,
    /// [`TaskState::active_symbols`].
    ActiveSymbols,
    /// [`TaskState::active_artifacts`].
    ActiveArtifacts,
    /// [`TaskState::unresolved`].
    Unresolved,
    /// [`TaskState::deliverable_ref`]. The host's alone: a model's proposal
    /// cannot name it.
    DeliverableRef,
}

impl TaskStateField {
    /// Every field, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Status,
            Self::CurrentPlanRef,
            Self::ActiveConstraintIds,
            Self::Completed,
            Self::Current,
            Self::Blocked,
            Self::ActiveFiles,
            Self::ActiveSymbols,
            Self::ActiveArtifacts,
            Self::Unresolved,
            Self::DeliverableRef,
        ]
    }
}

/// A reference to one version of a task's plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskPlanRef {
    /// Which task's plan.
    pub task_id: TaskId,
    /// Which version of it.
    pub version: u64,
}

/// What kind of restriction a constraint expresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum TaskConstraintKind {
    /// A boundary on what may be changed.
    Scope,
    /// A required property of the result.
    Invariant,
    /// A prohibition.
    Prohibition,
    /// A commitment to an approach or technology.
    Decision,
}

/// Whether a constraint currently binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskConstraintStatus {
    /// In force.
    Active,
    /// Replaced by a later constraint; retained for history.
    Superseded,
    /// Withdrawn; retained for history.
    Withdrawn,
    /// Past its expiry.
    Expired,
}

/// A structured runtime-discovered or policy-derived restriction.
///
/// Distinct from [`Task::initial_constraints`], which is contractual. A
/// capability denial, an unavailable resource, or a newly discovered invariant
/// creates one of these and activates it in
/// [`TaskState::active_constraint_ids`] — it does **not** rewrite the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskConstraint {
    /// Stable identity.
    pub id: TaskConstraintId,
    /// The task this constrains.
    pub task_id: TaskId,
    /// What kind of restriction this is.
    pub kind: TaskConstraintKind,
    /// The restriction itself.
    pub content: String,
    /// The event that established it.
    pub source_event_id: EventId,
    /// How well supported it is.
    pub authority: EvidenceAuthority,
    /// Whether it currently binds.
    pub status: TaskConstraintStatus,
    /// When it was established.
    pub created_at: Timestamp,
    /// When it stops binding, if it does.
    pub expires_at: Option<Timestamp>,
}

impl TaskConstraint {
    /// Whether it is a refusal the person gave when asked: authority
    /// `USER_EXPLICIT`, which the approval desk records for a person's no
    /// alone and the repository refuses for any source but a person's
    /// `approval.denied` of the same task. Every other recorded constraint, a
    /// policy rule's refusal among them, is not.
    #[must_use]
    pub fn is_persons(&self) -> bool {
        self.authority == EvidenceAuthority::UserExplicit
    }

    /// The origin its words carry when the host copies them into another
    /// contract, a child's at admission or a fork's at its cut: a person's
    /// refusal's, `PERSON_REFUSAL`; any other's, `POLICY_REFUSAL`, as migration
    /// 0040 attributes a stored copy.
    #[must_use]
    pub fn carried_origin(&self) -> ConstraintOrigin {
        if self.is_persons() {
            ConstraintOrigin::PersonRefusal
        } else {
            ConstraintOrigin::PolicyRefusal
        }
    }

    /// Its words as a term of another contract, with the origin they carry.
    #[must_use]
    pub fn carried(&self) -> ContractConstraint {
        ContractConstraint::new(self.content.clone(), self.carried_origin())
    }
}

/// Lifecycle of one plan step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlanStepStatus {
    /// Not yet eligible.
    Pending,
    /// Dependencies satisfied.
    Ready,
    /// Currently being worked.
    Active,
    /// Cannot progress.
    Blocked,
    /// Finished successfully.
    Completed,
    /// Deliberately not done.
    Skipped,
    /// Attempted and failed.
    Failed,
}

/// One step of a task plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PlanStep {
    /// Stable identity within the plan.
    pub id: String,
    /// What the step does.
    pub description: String,
    /// Lifecycle state.
    pub status: PlanStepStatus,
    /// Steps that must complete first.
    pub dependencies: Vec<String>,
    /// Which agent holds this step, once it has been delegated.
    pub owner_agent_id: Option<AgentId>,
    /// How the step is verified, when it is.
    pub verification: Option<String>,
}

/// Structured operational intent for a task.
///
/// A standalone versioned object with one home. [`TaskState`] references it by
/// [`TaskState::current_plan_ref`] rather than embedding it.
///
/// Plan state must survive compaction without relying on transcript summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskPlan {
    /// The task this plan belongs to.
    pub task_id: TaskId,
    /// Monotonic plan version.
    pub version: u64,
    /// The ordered steps.
    pub steps: Vec<PlanStep>,
    /// The step currently in focus, by [`PlanStep::id`].
    pub current_step: Option<String>,
    /// The event that established this plan version.
    pub source_event_id: EventId,
    /// When this version was recorded.
    pub updated_at: Timestamp,
}

impl TaskPlan {
    /// A reference to this plan version.
    #[must_use]
    pub const fn reference(&self) -> TaskPlanRef {
        TaskPlanRef {
            task_id: self.task_id,
            version: self.version,
        }
    }
}

/// What a task's taint says about it. Closed: `PRIVATE_DATA` alone in this
/// build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaintKind {
    /// The task read from a source its person marked private, `data =
    /// "private"`: a call's result, a resource or a prompt of a private
    /// integration, or a tainted child's result, message or change set.
    PrivateData,
}

/// A task's taint: the host's record that a task read from a private source.
///
/// The host's record beside the task, never a field of [`TaskState`], which
/// the agent updates, so no `task.update` can clear it. One per task, kind and
/// source, recorded by `task.tainted` in the commit of the result that caused
/// it, and never cleared within its task: a new task begins clean. It
/// constrains what the task may send outward; it grants nothing and refuses
/// nothing by itself, the profile layer's built-in rule asking the person in
/// its place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TaskTaint {
    /// The task tainted.
    pub task_id: TaskId,
    /// What it says.
    pub kind: TaintKind,
    /// Whose data it read, carried unchanged as the taint passes between
    /// parent and child or to a fork.
    #[serde(flatten)]
    pub source: TaintSource,
    /// The operation whose result first carried the data out of the source:
    /// the call, the resource's read, or the delegation a private remote
    /// agent's task answers. Absent for a prompt its person invoked, which
    /// no operation stands for: the `task.tainted` that recorded it is
    /// caused by the person's message. Carried unchanged as the taint passes
    /// on, so every tainted task names the read it descends from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<crate::ids::OperationId>,
    /// The task the taint passed from: a child whose result, message or
    /// change set its parent received, the parent whose delegation admitted
    /// a child, or the task a fork copied. Absent when the task's own read
    /// caused it.
    pub from_task_id: Option<TaskId>,
    /// When it was recorded.
    pub tainted_at: Timestamp,
}

/// Whose private data a task read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub enum TaintSource {
    /// A private integration's: an MCP server's or a remote agent's.
    #[serde(rename = "integration_id")]
    Integration(crate::ids::ExtensionId),
    /// A site's of the web, where the task's person is signed in for their
    /// agents: `example.com`.
    #[serde(rename = "site")]
    Site(String),
}

impl TaintSource {
    /// The integration it is, where it is one.
    #[must_use]
    pub const fn integration(&self) -> Option<crate::ids::ExtensionId> {
        match self {
            Self::Integration(id) => Some(*id),
            Self::Site(_) => None,
        }
    }

    /// The site it is, where it is one.
    #[must_use]
    pub fn site(&self) -> Option<&str> {
        match self {
            Self::Integration(_) => None,
            Self::Site(site) => Some(site),
        }
    }
}

impl TaskTaint {
    /// Refuse a taint that names itself as where it passed from.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        if self.from_task_id == Some(self.task_id) {
            return Err(crate::error::DomainError::Malformed {
                field: "task_taint.from_task_id",
                reason: "a taint passes from another task, never from its own",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A delegation hands skills and tools by name, each spelled as the record
    // allows, at most eight skills and the policy's tools, each once; and a
    // spec written before either could be handed reads back handing none, and
    // is written back without either list.
    #[test]
    fn a_handed_skill_or_tool_is_named_as_the_record_allows_and_bounded() {
        let older: ContextSpec = serde_json::from_str(r#"{"files":["a"]}"#).unwrap();
        assert!(older.skills.is_empty() && older.tools.is_empty());
        let wire = serde_json::to_value(&older).unwrap();
        assert!(wire.get("skills").is_none() && wire.get("tools").is_none());
        let handed = ContextSpec {
            skills: vec!["pdf-forms".into()],
            tools: vec!["mcp.github.create_issue".into(), "skill.lint.run".into()],
            ..ContextSpec::default()
        };
        assert!(!handed.is_empty(), "a hand-over is an offer");
        assert!(handed.validate_handed(16).is_ok());
        assert!(handed.validate_handed(1).is_err(), "past the tools' bound");
        let back: ContextSpec =
            serde_json::from_value(serde_json::to_value(&handed).unwrap()).unwrap();
        assert_eq!(back, handed);
        for refused in [
            ContextSpec {
                skills: (0..=MAX_HANDED_SKILLS).map(|i| format!("s{i}")).collect(),
                ..ContextSpec::default()
            },
            ContextSpec {
                skills: vec!["Not A Skill".into()],
                ..ContextSpec::default()
            },
            ContextSpec {
                skills: vec!["pdf".into(), "pdf".into()],
                ..ContextSpec::default()
            },
            ContextSpec {
                tools: vec!["filesystem.write".into()],
                ..ContextSpec::default()
            },
            ContextSpec {
                tools: vec!["mcp.github".into()],
                ..ContextSpec::default()
            },
            ContextSpec {
                tools: vec!["workspace.read.all".into()],
                ..ContextSpec::default()
            },
            ContextSpec {
                tools: vec!["mcp.git hub.x".into()],
                ..ContextSpec::default()
            },
            ContextSpec {
                tools: vec![format!("mcp.a.{}", "b".repeat(64))],
                ..ContextSpec::default()
            },
            ContextSpec {
                tools: vec!["skill.lint.run".into(), "skill.lint.run".into()],
                ..ContextSpec::default()
            },
        ] {
            assert!(refused.validate_handed(16).is_err(), "{refused:?}");
        }
    }

    // A taint names its kind, its source integration and the read it descends
    // from, and the task it passed from only when another task's, never its
    // own.
    #[test]
    fn a_taint_passes_from_another_task_and_never_its_own() {
        let task = TaskId::generate();
        let mut taint = TaskTaint {
            task_id: task,
            kind: TaintKind::PrivateData,
            source: TaintSource::Integration(crate::ids::ExtensionId::generate()),
            operation_id: Some(crate::ids::OperationId::generate()),
            from_task_id: None,
            tainted_at: Timestamp::UNIX_EPOCH,
        };
        assert!(taint.validate().is_ok());
        assert_eq!(
            serde_json::to_value(TaintKind::PrivateData).unwrap(),
            "PRIVATE_DATA"
        );
        taint.from_task_id = Some(TaskId::generate());
        assert!(taint.validate().is_ok());
        taint.from_task_id = Some(task);
        assert!(taint.validate().is_err());

        // A source is told by the name of what it is, as an integration's was
        // before there was another kind.
        for (source, name) in [
            (taint.source.clone(), "integration_id"),
            (TaintSource::Site("example.com".into()), "site"),
        ] {
            taint.source = source.clone();
            let wire = serde_json::to_value(&taint).unwrap();
            assert!(wire[name].is_string(), "{wire}");
            assert_eq!(
                serde_json::from_value::<TaskTaint>(wire).unwrap().source,
                source
            );
        }
    }

    #[test]
    fn a_context_spec_written_before_inputs_existed_still_decodes() {
        // `tasks.context_spec` rows written before inputs existed have no
        // `inputs` or `sibling_reasoning`; they read as handing nothing on.
        let spec: ContextSpec = serde_json::from_str(r#"{"files":["src/lib.rs"]}"#).unwrap();
        assert!(spec.inputs.is_empty());
        assert_eq!(spec.sibling_reasoning, SiblingReasoning::Summary);
        assert!(
            serde_json::from_str::<ContextSpec>("{}")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_input_is_a_kind_and_an_identity_and_counts_as_an_offer() {
        let changeset = ChangeSetId::generate();
        let result = AgentResultId::generate();
        let spec = ContextSpec {
            inputs: vec![
                ContextInput::Changeset(changeset),
                ContextInput::Result(result),
            ],
            ..ContextSpec::default()
        };
        assert!(!spec.is_empty());
        assert_eq!(spec.changesets().collect::<Vec<_>>(), vec![changeset]);
        assert_eq!(spec.results().collect::<Vec<_>>(), vec![result]);
        let value = serde_json::to_value(spec.inputs[0]).unwrap();
        assert_eq!(value["kind"], "CHANGESET");
        assert!(SiblingReasoning::Full > SiblingReasoning::Summary);
        assert!(SiblingReasoning::Summary > SiblingReasoning::Hidden);
    }

    fn contract() -> Task {
        Task {
            forked_from_task_id: None,
            continues_task_id: None,
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
            id: TaskId::generate(),
            session_id: SessionId::generate(),
            parent_task_id: None,
            assigned_agent_id: None,
            objective: "make the tests pass".into(),
            deliverable: Some("a green suite".into()),
            success_criteria: vec!["cargo test exits 0".into()],
            initial_constraints: vec!["do not modify generated files".into()],
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: Timestamp::UNIX_EPOCH,
            amended_at: None,
        }
    }

    #[test]
    fn terminal_states_are_exactly_the_finished_ones() {
        assert!(TaskStatus::Completed.is_terminal());
        assert!(TaskStatus::Failed.is_terminal());
        assert!(TaskStatus::Cancelled.is_terminal());
        assert!(!TaskStatus::Running.is_terminal());
        assert!(!TaskStatus::Blocked.is_terminal());
    }

    #[test]
    fn the_contract_carries_no_lifecycle_status() {
        // Status is execution progress, and lives in TaskState. If this ever
        // fails, the two records have started merging again.
        let json = serde_json::to_value(contract()).unwrap();
        let object = json.as_object().unwrap();
        assert!(!object.contains_key("status"));
        assert!(!object.contains_key("completed_at"));
        assert!(object.contains_key("contract_version"));
    }

    // A term written before origins were recorded is a bare string, read as
    // its words with no origin, standing where every term then stood; a term
    // is now written as an object, its origin only when known; and the origins
    // are a closed list, an unknown one refused rather than read as none.
    #[test]
    fn a_bare_string_term_reads_as_its_words_with_no_origin_and_fails_closed() {
        let older: Vec<ContractConstraint> =
            serde_json::from_str(r#"["do not modify generated files"]"#).unwrap();
        assert_eq!(
            older,
            [ContractConstraint::unattributed(
                "do not modify generated files"
            )]
        );
        assert!(!older[0].is_persons());
        assert_eq!(older[0].standing(), ContextAuthority::ActiveTaskState);
        assert_eq!(
            serde_json::to_string(&older).unwrap(),
            r#"[{"text":"do not modify generated files"}]"#
        );
        let given = ContractConstraint::new("stay in src", ConstraintOrigin::Person);
        let wire = serde_json::to_string(&given).unwrap();
        assert_eq!(wire, r#"{"text":"stay in src","origin":"PERSON"}"#);
        assert_eq!(
            serde_json::from_str::<ContractConstraint>(&wire).unwrap(),
            given
        );
        assert!(
            serde_json::from_str::<ContractConstraint>(r#"{"text":"x","origin":"AGENT"}"#).is_err(),
            "an origin outside the closed list is refused"
        );
        assert!(serde_json::from_str::<ContractConstraint>("7").is_err());
    }

    // A person's term and a person's refusal stand at the person's own
    // standing; a policy's refusal stays at the task's state, whatever its
    // words.
    #[test]
    fn only_a_persons_term_or_refusal_reaches_the_persons_standing() {
        assert_eq!(
            ConstraintOrigin::ALL,
            [
                ConstraintOrigin::Person,
                ConstraintOrigin::PersonRefusal,
                ConstraintOrigin::PolicyRefusal
            ]
        );
        for origin in ConstraintOrigin::ALL {
            let term = ContractConstraint::new("words", *origin);
            assert_eq!(
                term.is_persons(),
                *origin != ConstraintOrigin::PolicyRefusal
            );
            assert_eq!(
                term.standing(),
                if term.is_persons() {
                    ContextAuthority::UserConstraint
                } else {
                    ContextAuthority::ActiveTaskState
                }
            );
        }
        assert_eq!(
            serde_json::to_value(ConstraintOrigin::PersonRefusal).unwrap(),
            "PERSON_REFUSAL"
        );
    }

    // A person's refusal's words carried into another contract keep the
    // person's standing as `PERSON_REFUSAL`; a policy rule's refusal's, and any
    // recorded constraint's not the person's, are `POLICY_REFUSAL`, whatever
    // their words say.
    #[test]
    fn a_carried_refusal_keeps_the_persons_standing_only_when_the_person_gave_it() {
        let refusal = |authority| TaskConstraint {
            id: TaskConstraintId::generate(),
            task_id: TaskId::generate(),
            kind: TaskConstraintKind::Prohibition,
            content: "the person said no".into(),
            source_event_id: EventId::generate(),
            authority,
            status: TaskConstraintStatus::Active,
            created_at: Timestamp::UNIX_EPOCH,
            expires_at: None,
        };
        let persons = refusal(EvidenceAuthority::UserExplicit);
        assert!(persons.is_persons());
        assert_eq!(
            persons.carried(),
            ContractConstraint::new("the person said no", ConstraintOrigin::PersonRefusal)
        );
        assert_eq!(
            persons.carried().standing(),
            ContextAuthority::UserConstraint
        );
        for authority in [
            EvidenceAuthority::ToolDirectObservation,
            EvidenceAuthority::UserConfirmed,
            EvidenceAuthority::AgentInference,
        ] {
            let other = refusal(authority);
            assert!(!other.is_persons(), "{authority:?}");
            assert_eq!(
                other.carried().origin,
                Some(ConstraintOrigin::PolicyRefusal),
                "{authority:?}"
            );
            assert_eq!(
                other.carried().standing(),
                ContextAuthority::ActiveTaskState
            );
        }
    }

    // `Task::is_contract_change` compares the words and the origins, so moving
    // a term's standing is a change to the contract.
    #[test]
    fn a_terms_origin_is_part_of_the_contract() {
        let original = contract();
        let mut raised = original.clone();
        raised.initial_constraints[0].origin = Some(ConstraintOrigin::Person);
        assert!(original.is_contract_change(&raised));
        assert_eq!(raised.constraint_words(), original.constraint_words());
    }

    #[test]
    fn a_material_change_is_a_contract_amendment() {
        let original = contract();

        let mut moved_goalposts = original.clone();
        moved_goalposts.success_criteria = vec!["cargo test mostly exits 0".into()];
        assert!(
            original.is_contract_change(&moved_goalposts),
            "changing the success criteria is an amendment, not an update"
        );

        let mut reassigned = original.clone();
        reassigned.assigned_agent_id = Some(AgentId::generate());
        assert!(
            !original.is_contract_change(&reassigned),
            "handing the task to another agent does not change what was asked"
        );
    }

    #[test]
    fn execution_state_is_separate_and_separately_versioned() {
        let task = contract();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        assert_eq!(state.task_id, task.id);
        assert_eq!(state.status, TaskStatus::Created);
        // Two independent versions: amending the contract does not advance
        // execution, and progressing does not amend the contract.
        assert_eq!(state.version, 1);
        assert_eq!(task.contract_version, 1);

        let json = serde_json::to_value(&state).unwrap();
        let object = json.as_object().unwrap();
        for contractual in [
            "objective",
            "deliverable",
            "success_criteria",
            "initial_constraints",
        ] {
            assert!(
                !object.contains_key(contractual),
                "TaskState must not carry {contractual}"
            );
        }
    }

    #[test]
    fn a_plan_is_referenced_rather_than_embedded() {
        let plan = TaskPlan {
            task_id: TaskId::generate(),
            version: 3,
            steps: vec![PlanStep {
                id: "s1".into(),
                description: "read the failing test".into(),
                status: PlanStepStatus::Active,
                dependencies: Vec::new(),
                owner_agent_id: Some(AgentId::generate()),
                verification: None,
            }],
            current_step: Some("s1".into()),
            source_event_id: EventId::generate(),
            updated_at: Timestamp::UNIX_EPOCH,
        };

        let mut state = TaskState::initial(plan.task_id, Timestamp::UNIX_EPOCH);
        state.current_plan_ref = Some(plan.reference());

        let json = serde_json::to_value(&state).unwrap();
        assert!(
            json.as_object().unwrap().get("steps").is_none(),
            "no second plan shape"
        );
        assert_eq!(state.current_plan_ref.unwrap().version, 3);
    }

    #[test]
    fn the_changed_field_list_names_only_what_moved() {
        let before = TaskState::initial(TaskId::generate(), Timestamp::UNIX_EPOCH);

        let mut after = before.clone();
        after.version = before.version + 1;
        after.updated_at = Timestamp::UNIX_EPOCH;
        after.source_events.push(EventId::generate());
        assert!(
            before.changed_fields(&after).is_empty(),
            "bookkeeping is not a coordination change"
        );

        after.status = TaskStatus::Running;
        after.current.push("read the failing test".into());
        assert_eq!(
            before.changed_fields(&after),
            vec![TaskStateField::Status, TaskStateField::Current],
            "reported in TaskStateField::all order, so the list is stable"
        );
    }

    #[test]
    fn the_field_vocabulary_covers_every_mutable_field() {
        // The list is closed, and it has to track TaskState: a field nothing
        // can name is a change no event can report. Every optional field is
        // set, so a field skipped when absent is still seen here.
        let mut state = TaskState::initial(TaskId::generate(), Timestamp::UNIX_EPOCH);
        state.deliverable_ref = Some(ArtifactId::generate());
        let json = serde_json::to_value(state).unwrap();
        let bookkeeping = ["task_id", "version", "updated_at", "source_events"];
        let named: Vec<String> = TaskStateField::all()
            .iter()
            .map(|f| {
                serde_json::to_value(f)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_lowercase()
            })
            .collect();
        for key in json.as_object().unwrap().keys() {
            if bookkeeping.contains(&key.as_str()) {
                continue;
            }
            assert!(named.contains(key), "TaskState.{key} has no TaskStateField");
        }
        assert_eq!(TaskStateField::all().len(), 11);
    }

    #[test]
    fn every_status_round_trips() {
        for status in TaskStatus::all() {
            let json = serde_json::to_string(status).unwrap();
            assert_eq!(&serde_json::from_str::<TaskStatus>(&json).unwrap(), status);
        }
        assert_eq!(TaskStatus::all().len(), 9, "this list is closed");
    }
}
