//! Sessions and turns.
//!
//! A session survives frontend disconnect. A session is **not** the raw
//! transcript; the transcript is a projection over the events associated with
//! the session.

use serde::{Deserialize, Serialize};

use crate::checkpoint::{GlobalSeqRange, LedgerCursor};
use crate::ids::{
    AgentId, DeploymentId, EventId, PersonQuestionId, PrincipalId, SessionId, TaskId, TurnId,
    WorkerId,
};
use crate::time::Timestamp;

/// Lifecycle of a session.
///
/// Closed. A deleted session has no status: its row is gone, and a
/// [`SessionDeletion`] stands for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionStatus {
    /// Recorded but not yet started.
    Created,
    /// Currently able to make progress.
    Active,
    /// Deliberately halted; resumable. A paused session starts no model
    /// call, and only an `ACTIVE` one is paused.
    Paused,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
    /// Retained for history, not resumable without explicit revival: an
    /// unarchive restores [`Session::archived_from`].
    Archived,
}

impl SessionStatus {
    /// Whether a session in this status may be archived: any but `CREATED`,
    /// which has not yet started, and `ARCHIVED` itself.
    #[must_use]
    pub const fn may_be_archived(self) -> bool {
        matches!(
            self,
            Self::Active | Self::Paused | Self::Completed | Self::Failed | Self::Cancelled
        )
    }

    /// Every status, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Created,
            Self::Active,
            Self::Paused,
            Self::Completed,
            Self::Failed,
            Self::Cancelled,
            Self::Archived,
        ]
    }
}

/// Who owns a session's lifetime.
///
/// Closing a frontend does not delete or implicitly cancel a session, and
/// detaching removes only the client subscription — *unless* the session was
/// explicitly configured otherwise. The default is therefore host-owned, which
/// is expressed as a value rather than as a convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionLifecycle {
    /// The session outlives every client. The default.
    #[default]
    HostOwned,
    /// The session ends when its client detaches. Opt-in only.
    ClientAttached,
}

/// Durable continuity for an interactive or autonomous root-agent execution tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Session {
    /// Stable identity.
    pub id: SessionId,
    /// Whose authority this session exercises.
    pub principal_id: PrincipalId,
    /// The root of this session's agent tree. `None` until the root is admitted.
    pub root_agent_id: Option<AgentId>,
    /// Lifecycle state.
    pub status: SessionStatus,
    /// Who owns the session's lifetime. Host-owned unless explicitly opted out.
    pub lifecycle: SessionLifecycle,
    /// The session this one was forked from.
    ///
    /// Forking stores lineage rather than physically duplicating history.
    pub parent_session_id: Option<SessionId>,
    /// The point in the parent's history this fork diverged at.
    ///
    /// A [`LedgerCursor`] rather than a bare event id or a per-stream sequence:
    /// a session's history spans several primary stream kinds, so only a ledger
    /// position can express a complete historical cut.
    pub fork_cursor: Option<LedgerCursor>,
    /// The task currently in focus, if any.
    pub current_task_id: Option<TaskId>,
    /// The worker currently hosting this session, if any. Non-authoritative:
    /// losing the worker does not lose the session.
    pub active_worker_id: Option<WorkerId>,
    /// When the session was created.
    pub created_at: Timestamp,
    /// When the session record last changed.
    pub updated_at: Timestamp,
    /// A person's pin of the session's routing, if any.
    pub route_pin: Option<RoutePin>,
    /// The reasoning level a person set for the session's turns, if any;
    /// without one, the host's default. Absent from every record written before
    /// it existed.
    #[serde(default)]
    pub reasoning: Option<SessionReasoning>,
    /// The speed a person set for the session's calls, if any; without one,
    /// each deployment's own. Absent from every record written before it
    /// existed.
    #[serde(default)]
    pub speed: Option<SessionSpeed>,
    /// What the session is called, where anyone has called it anything; absent
    /// from every record written before it existed.
    #[serde(default)]
    pub title: Option<SessionTitle>,
    /// The status an archived session was archived from, which an unarchive
    /// restores, since `ARCHIVED` overwrites it. Present exactly while the
    /// session is `ARCHIVED`, and absent from every record written before it
    /// existed.
    #[serde(default)]
    pub archived_from: Option<SessionStatus>,
    /// Optimistic concurrency version.
    pub version: u64,
}

/// What is left of a deleted session: its identity, who deleted it, when,
/// and the ranges of the ledger removed with it, and nothing it held.
///
/// Deletion removes history explicitly and permanently: the record goes with
/// its history, and this tombstone is what lets `oath doctor` tell the gap a
/// deletion leaves in `global_seq` from corruption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionDeletion {
    /// The session that was deleted.
    pub session_id: SessionId,
    /// Who deleted it.
    pub deleted_by: PrincipalId,
    /// When.
    pub deleted_at: Timestamp,
    /// The ledger positions removed, in ascending order.
    pub removed: Vec<GlobalSeqRange>,
}

/// What deleting a session removed, what it kept and why, and what no host
/// can recall. Counts and identities only: nothing the session held.
///
/// A preview, made before the person confirms, counts the same things and
/// removes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionDeletionReport {
    /// What was removed, by kind.
    pub removed: DeletedRecords,
    /// What was kept, and why each is kept.
    pub kept: KeptRecords,
    /// What left this host and cannot be recalled by it.
    pub beyond_recall: BeyondRecall,
}

/// What a deletion removed, counted by kind. Each count is of rows, so a
/// person reads how much of the store the session was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DeletedRecords {
    /// Events of its history, the ledger positions the tombstone names.
    pub events: u64,
    /// Turns.
    pub turns: u64,
    /// Tasks, with their states, constraints and taints.
    pub tasks: u64,
    /// Agents, the root and its children.
    pub agents: u64,
    /// Operations its agents journaled.
    pub operations: u64,
    /// Processes its agents started, a kernel's among them.
    pub processes: u64,
    /// Approvals asked of its person.
    pub approvals: u64,
    /// Capability grants its agents held.
    pub grants: u64,
    /// Budgets of the session, its tasks and agents.
    pub budgets: u64,
    /// Its children's workspace views.
    pub workspace_views: u64,
    /// Change sets of those views. A change already published stays in the
    /// folder it was published to.
    pub change_sets: u64,
    /// Messages between its agents.
    pub messages: u64,
    /// Results its children and remote agents returned.
    pub agent_results: u64,
    /// Route leases.
    pub route_leases: u64,
    /// Model calls, with the context each was compiled from and the route
    /// chosen for it.
    pub model_calls: u64,
    /// Context checkpoints.
    pub context_checkpoints: u64,
    /// Runtime checkpoints.
    pub runtime_checkpoints: u64,
    /// Python kernels.
    pub kernels: u64,
    /// Kernel saves.
    pub kernel_saves: u64,
    /// Working-memory notes.
    pub working_memory: u64,
    /// Questions its root put to its person.
    pub person_questions: u64,
    /// Changes of its person's settings that its agent proposed.
    #[serde(default)]
    pub setting_proposals: u64,
    /// Memory proposals drawn from it, with the questions about their scope.
    pub memory_proposals: u64,
    /// Memories forgotten, their words purged and their identities kept,
    /// because the session was all their evidence.
    pub memories_forgotten: u64,
    /// Evidence the session gave memories that other evidence keeps.
    pub memory_evidence: u64,
    /// Tasks it sent remote agents.
    pub remote_tasks: u64,
    /// Tasks it gave program agents.
    #[serde(default)]
    pub program_tasks: u64,
    /// Extensions recorded for it alone, such as an editor's servers, with
    /// their tools, resources and prompts.
    pub extensions: u64,
    /// Policy rules scoped to the session or one of its tasks.
    pub policy_rules: u64,
    /// Artifacts nothing surviving references, their records and their
    /// content.
    pub artifacts: u64,
}

/// What a deletion kept, and why each is kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KeptRecords {
    /// Artifacts the session referenced that surviving history also
    /// references, kept with their content.
    pub artifacts_still_referenced: u64,
    /// Memories that lost the session's evidence and keep other evidence.
    pub memories_with_other_evidence: u64,
    /// Standing policy rules the person made by answering one of its
    /// approvals: the person's policy, kept, no longer naming the approval.
    pub policy_rules_from_its_approvals: u64,
}

/// What left the host and cannot be recalled by it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BeyondRecall {
    /// Tasks the session sent remote agents, which keep their own copy.
    pub remote_tasks_sent: u64,
    /// Tasks the session gave program agents that started, whose vendors keep
    /// what they were sent.
    #[serde(default)]
    pub program_tasks_started: u64,
    /// Telemetry deliveries whose watermark passed the session's first
    /// event: their destinations keep what was exported to them.
    pub telemetry_deliveries: u64,
}

/// Where a [`PersonQuestion`] is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PersonQuestionStatus {
    /// Asked and waiting for the person.
    Pending,
    /// The person answered it.
    Answered,
    /// It ended unanswered: its turn was cancelled, or its session closed,
    /// archived or deleted.
    Withdrawn,
}

/// A question a session's root agent put to its person, which its turn
/// waits durably to have answered (`USER_INPUT`).
///
/// The question and the answer are words between the agent and the person,
/// bounded and inline. An answer grants nothing: an effect still
/// needs its grant and, where policy says so, an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PersonQuestion {
    /// Stable identity.
    pub id: PersonQuestionId,
    /// The session whose person is asked.
    pub session_id: SessionId,
    /// The root task the question is for.
    pub task_id: TaskId,
    /// The root agent that asked.
    pub agent_id: AgentId,
    /// What it asked.
    pub question: String,
    /// The answers it offered, which constrain nothing: the person's words
    /// are the answer.
    pub choices: Vec<String>,
    /// Where it is.
    pub status: PersonQuestionStatus,
    /// The person's answer, set with `ANSWERED` and only then.
    pub answer: Option<String>,
    /// Who answered it, set with `ANSWERED` and only then.
    pub answered_by: Option<PrincipalId>,
    /// When it was asked.
    pub asked_at: Timestamp,
    /// When it was answered, set with `ANSWERED` and only then.
    pub answered_at: Option<Timestamp>,
}

impl PersonQuestionStatus {
    /// Every status, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Pending, Self::Answered, Self::Withdrawn]
    }
}

/// One stretch a session spent `PAUSED`: from its `session.paused` to the
/// `session.resumed` that followed, or still paused when that is `None`.
pub type PausedSpan = (Timestamp, Option<Timestamp>);

/// How much of `from` to `to` a session spent paused, in milliseconds, given
/// its paused stretches in order, one still paused running to `to`.
///
/// Time paused counts as waiting, not as working time, so a task's wall-time
/// limit leaves it out, read from the session's pause and resume events. Pure,
/// so a host reading the events and a test reading a fixed clock agree on it.
#[must_use]
pub fn paused_ms(spans: &[PausedSpan], from: Timestamp, to: Timestamp) -> u64 {
    let (from, to) = (from.unix_nanos(), to.unix_nanos());
    let total: i128 = spans
        .iter()
        .map(|(paused, resumed)| {
            let start = paused.unix_nanos().max(from);
            let end = resumed.map_or(to, |r| r.unix_nanos()).min(to);
            (end - start).max(0)
        })
        .sum();
    u64::try_from(total / 1_000_000).unwrap_or(u64::MAX)
}

/// What a pin holds a session's routing. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoutePinKind {
    /// One model, by its configured name.
    Model,
    /// One provider kind.
    Provider,
}

/// A person's pin of a session's routing: a hard constraint on every route the
/// session's agents take, fallback included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RoutePin {
    /// A model or a provider.
    pub kind: RoutePinKind,
    /// The model's configured name, or the provider kind's configuration
    /// name.
    pub target: String,
    /// Who set it.
    pub principal_id: PrincipalId,
    /// When.
    pub set_at: Timestamp,
}

/// The reasoning level a person set for a session's turns: a preference, never
/// a requirement. Each route decision asks the chosen deployment for it where
/// it offers it and for the nearest level it offers otherwise
/// ([`crate::inference::ModelConstraints::nearest_reasoning`]), and the
/// decision records both. It never changes which deployment is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionReasoning {
    /// The level.
    pub level: crate::inference::ReasoningIntensity,
    /// Who set it.
    pub principal_id: PrincipalId,
    /// When.
    pub set_at: Timestamp,
}

/// How fast a person set a session's calls to be served: a preference, never a
/// requirement. A deployment whose provider sells no such speed serves them at the
/// one it has, and which deployment is chosen never changes for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionSpeed {
    /// The speed.
    pub speed: crate::inference::Speed,
    /// Who set it.
    pub principal_id: PrincipalId,
    /// When.
    pub set_at: Timestamp,
}

/// The most characters a session's title has: a line of a list, with room beside it.
pub const MOST_TITLE: usize = 100;

/// Who called a session what it is called. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TitleGiver {
    /// Its person, whose title stands until they give another or take it back.
    Person,
    /// Its agent, as it found what the work is and as the work turned.
    Agent,
    /// The first line of its first prompt, until somebody says better.
    Prompt,
}

/// What a session is called, by each who called it something: its person's word before its
/// agent's, and either before the prompt it began with. Each is kept, so that a person who takes
/// theirs back has the agent's again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionTitle {
    /// What its person calls it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// What its agent called it last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// How its first prompt begins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

impl SessionTitle {
    /// What it is called.
    #[must_use]
    pub fn called(&self) -> Option<&str> {
        (self.person.as_deref())
            .or(self.agent.as_deref())
            .or(self.prompt.as_deref())
    }

    /// What `by` calls it.
    pub fn of(&mut self, by: TitleGiver) -> &mut Option<String> {
        match by {
            TitleGiver::Person => &mut self.person,
            TitleGiver::Agent => &mut self.agent,
            TitleGiver::Prompt => &mut self.prompt,
        }
    }

    /// The same for a session forked from the one so called: what it is called says it is the
    /// fork, so that the two can be told apart in a list.
    #[must_use]
    pub fn forked(mut self) -> Self {
        const FORK: &str = " (fork)";
        let by = if self.person.is_some() {
            TitleGiver::Person
        } else if self.agent.is_some() {
            TitleGiver::Agent
        } else {
            TitleGiver::Prompt
        };
        if let Some(title) = self.of(by)
            && !title.ends_with(FORK)
        {
            *title = cut_title(title, MOST_TITLE - FORK.chars().count());
            title.push_str(FORK);
        }
        self
    }
}

/// `words` as a title: one line, each run of spaces one, nothing in it that cannot be seen, and
/// no more than [`MOST_TITLE`] characters, cut between words where it can be. None where nothing
/// is left.
#[must_use]
pub fn title_of(words: &str) -> Option<String> {
    let line: String = words
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| !crate::text::is_invisible(*c))
        .collect();
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    (!line.is_empty()).then(|| cut_title(&line, MOST_TITLE))
}

/// The title a first prompt gives: its first line that says something, without what marks it as a
/// heading or a quotation, the fence of a block of code passed over.
#[must_use]
pub fn title_of_prompt(prompt: &str) -> Option<String> {
    prompt
        .lines()
        .map(|line| line.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '#' | '>')))
        .filter(|line| !line.starts_with("```") && !line.starts_with("~~~"))
        .filter(|line| line.chars().any(char::is_alphanumeric))
        .find_map(title_of)
}

/// `title` in `most` characters: whole where it fits, and else cut at the last space in its
/// second half, or where it must be.
fn cut_title(title: &str, most: usize) -> String {
    if title.chars().count() <= most {
        return title.to_owned();
    }
    let mut kept: String = title.chars().take(most.saturating_sub(1)).collect();
    let next_is_space = title.chars().nth(most.saturating_sub(1)) == Some(' ');
    if !next_is_space
        && let Some(space) = kept.rfind(' ')
        && space >= kept.len() / 2
    {
        kept.truncate(space);
    }
    let mut kept = kept.trim_end().to_owned();
    kept.push('\u{2026}');
    kept
}

/// Lifecycle of a turn.
///
/// Closed. A turn has no pre-start state: a turn exists because a continuation
/// was scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnStatus {
    /// Running.
    Running,
    /// Awaiting an external result.
    Waiting,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
}

/// Whether a person watches a root turn, declared by the act that admits it.
///
/// The list is closed. Fixed for the turn: no attach, detach, reconnect or
/// reload changes it, so a turn admitted unattended stays bounded as one
/// however it is watched later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnIntent {
    /// A person watches it from a client and can stop it: the full-screen
    /// client, the line shell, the editor adapter.
    Interactive,
    /// No person is known to watch it: a headless command, an evaluation,
    /// or a request that declared no intent.
    Unattended,
}

/// Why an agent-loop continuation stopped.
///
/// This list is closed, and an outcome is recorded **beside** a
/// [`TurnStatus`], never as one.
///
/// The two answer different questions. [`TurnStatus`] says which lifecycle state
/// the turn reached; `LoopOutcome` says why the loop stopped. Collapsing them
/// would make [`LoopOutcome::BudgetExhausted`] and [`LoopOutcome::PolicyBlocked`]
/// indistinguishable from an ordinary failure, which they must never be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LoopOutcome {
    /// The turn produced its result and stopped.
    TurnComplete,
    /// The turn produced its result and the task's success criteria were met.
    ///
    /// Distinct from [`LoopOutcome::TurnComplete`]: a final message does not
    /// complete a task.
    TaskComplete,
    /// The loop is waiting on something external and will continue when it
    /// arrives.
    Waiting,
    /// The loop was stopped by request.
    Cancelled,
    /// The loop could not proceed.
    Failed,
    /// A resource ceiling stopped the loop.
    ///
    /// Not a failure of the work: the same continuation may proceed under a
    /// larger allocation.
    BudgetExhausted,
    /// Authority refused an action the loop could not proceed without.
    ///
    /// Not a failure of the work either: the same continuation may proceed once
    /// the missing authority is granted.
    PolicyBlocked,
    /// The model declined to answer.
    ///
    /// A semantic outcome of inference, not an availability failure and not a
    /// runtime failure. The provider answered, the invocation is
    /// `COMPLETED`, and the turn reached [`TurnStatus::Completed`]: nothing
    /// malfunctioned, and the answer was a declining to answer.
    ///
    /// Distinct from [`Self::PolicyBlocked`], which is *this host's* authority
    /// refusing an action, and from [`Self::Failed`], which is something not
    /// working. Collapsing any of the three into another would make a refusal
    /// look like an outage, and invite cycling models to obtain a different
    /// answer.
    ///
    /// A refused turn produces no successful task deliverable. What the task
    /// does next is task policy, not this outcome's business.
    Refused,
    /// The turn's host stopped while it was running, and the next host to
    /// start found it so.
    ///
    /// Not [`Self::Failed`]: the turn did not fail, its host died, and the
    /// task continues in a new turn whose trigger is the recovery that
    /// settled this one. Recovery writes it for every turn it finds running,
    /// a child's as well as a root's.
    Interrupted,
}

/// Why a [`LoopOutcome::Failed`] turn's model gave no answer the loop could
/// take: its answers cut off at their output limit twice in a row, or empty
/// twice in a row.
///
/// Not an outcome: `LoopOutcome` is closed and does not change, the turn
/// ending `FAILED` as for a provider's failure. Evaluation counts each as a
/// failure of its own, never a completed turn, and reads it from the turn's
/// ending in the run that saw it; nothing in `state.db` records it. A closed
/// vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AnswerFailure {
    /// The model's answers were cut off at the output limit, twice in a row.
    CutOff,
    /// The model gave no answer, no text, no call and no refusal, twice in a
    /// row.
    Empty,
}

impl LoopOutcome {
    /// The lifecycle state a turn ending this way reaches.
    ///
    /// Total by construction. Four outcomes map to [`TurnStatus::Failed`] and
    /// none of them *becomes* it: the status answers "did the turn produce a
    /// result?", and the outcome, recorded alongside, still answers "why did it
    /// stop?".
    #[must_use]
    pub const fn turn_status(self) -> TurnStatus {
        match self {
            // `Refused` completes: the provider answered and the loop did what
            // it was asked. A declining answer is a result, and recording it as
            // a failed turn would put a working system's ordinary output in the
            // same bucket as an outage.
            Self::TurnComplete | Self::TaskComplete | Self::Refused => TurnStatus::Completed,
            Self::Waiting => TurnStatus::Waiting,
            Self::Cancelled => TurnStatus::Cancelled,
            Self::Failed | Self::BudgetExhausted | Self::PolicyBlocked => TurnStatus::Failed,
            // A host's death is not the turn's failure, and the outcome keeps
            // the difference while the status says no result was produced.
            Self::Interrupted => TurnStatus::Failed,
        }
    }

    /// Whether the loop stopped without leaving work scheduled.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Waiting)
    }

    /// Every outcome, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::TurnComplete,
            Self::TaskComplete,
            Self::Waiting,
            Self::Cancelled,
            Self::Failed,
            Self::BudgetExhausted,
            Self::PolicyBlocked,
            Self::Refused,
            Self::Interrupted,
        ]
    }
}

/// One user-visible agent continuation cycle.
///
/// A turn is **not** assumed to equal a single model call; it may contain many
/// [`crate::ids::InvocationId`] records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Turn {
    /// Stable identity.
    pub id: TurnId,
    /// The session this turn belongs to.
    pub session_id: SessionId,
    /// The task in focus during this turn, if any.
    pub task_id: Option<TaskId>,
    /// The root agent driving this turn.
    pub root_agent_id: AgentId,
    /// The agent whose loop this turn is: set on every turn written since
    /// turns named their agent, the root's included, and absent only on turns
    /// written before.
    #[serde(default)]
    pub agent_id: Option<AgentId>,
    /// Lifecycle state.
    pub status: TurnStatus,
    /// When the turn began.
    pub started_at: Timestamp,
    /// When the turn ended, if it has.
    pub completed_at: Option<Timestamp>,
    /// The event that triggered the continuation.
    pub trigger_event_id: EventId,
    /// Whether a person watches it, for a root turn; absent on a child's turn
    /// and on every turn written before turns recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<TurnIntent>,
    /// The budget it runs within, its own allocation, set exactly where
    /// `intent` is. A turn without one runs within its host's limits now, as
    /// every turn did before turns had allocations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_id: Option<crate::ids::BudgetId>,
}

/// Why a turn ended, in the person's words, carried by `turn.completed` as
/// `ending?`.
///
/// Beside the outcome, never in its place: [`LoopOutcome`] says why the loop
/// stopped as a closed value, and this says it in words, which attempts a
/// failure in the provider made, and, for a turn its host's stop or death
/// interrupted, when that host last showed it was alive. Absent for a turn
/// that completed. Explanatory, never authorizing.
///
/// This crate holds the record alone: the runtime writes its detail, its
/// attempts and its `host_last_alive_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnEnding {
    /// The reason in the person's words, the text an in-process command
    /// prints, passed through [`crate::secret::redact`] and kept to
    /// [`TurnEnding::DETAIL_CHARS`].
    pub detail: String,
    /// For a failure in the provider, each attempt the chain made, in order,
    /// at most [`TurnEnding::ATTEMPTS`]; empty otherwise and left out of the
    /// serialization.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<TurnAttempt>,
    /// For a turn recovery or a daemon's stop ended
    /// [`LoopOutcome::Interrupted`], the last sign of life of the host that
    /// ran it: the later of its heartbeat and its latest event. Absent
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_last_alive_at: Option<Timestamp>,
    /// For a turn that ended [`LoopOutcome::BudgetExhausted`], the bound it reached. Absent
    /// otherwise, and for a turn recorded before it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<TurnBound>,
}

/// What a turn is bounded in. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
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
}

/// One attempt of a failed chain, as a turn's ending names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnAttempt {
    /// The deployment tried.
    pub deployment_id: DeploymentId,
    /// Its configured name, as `models.toml` gives it, which the person's
    /// words name. Recorded beside the identity, since a client is
    /// shown the name and never a deployment's identity.
    pub deployment: String,
    /// The endpoint's host, never its path, query or credential; absent for
    /// a deployment with no endpoint of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_host: Option<String>,
    /// The class of its failure.
    pub error_class: crate::inference::RetryReason,
    /// The provider's or the transport's message, redacted and kept to
    /// [`TurnAttempt::MESSAGE_CHARS`]; absent when there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// What a turn used, summed over its invocations, carried by
/// `turn.completed` as `usage?`.
///
/// This crate holds the record alone: the runtime computes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TurnUsage {
    /// Tokens sent.
    pub input_tokens: u64,
    /// Tokens generated.
    pub output_tokens: u64,
    /// Reasoning tokens billed apart, summed over the invocations that
    /// reported them; absent when none did, which is not zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    /// Of the tokens generated, those its models thought in, as
    /// `reasoning_tokens`: counted in `output_tokens` and never beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_tokens: Option<u64>,
    /// Input tokens served from the provider's cache, as `reasoning_tokens`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    /// Tokens written to the provider's cache, as `reasoning_tokens`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    /// The turn's cost in micro-units, present exactly when `priced` is
    /// [`Priced::Priced`]: an unpriced turn has no cost, never a cost of
    /// zero, and a plan's is told as the plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    /// Whether it has a price.
    pub priced: Priced,
    /// How many model invocations it made.
    pub invocations: u64,
    /// The last call's input against its route's window, when the turn made
    /// a call whose manifest named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextFill>,
}

/// How full a route's window was: the last call's input tokens against the
/// window its manifest named (`context_limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextFill {
    /// The last call's input tokens.
    pub input_tokens: u64,
    /// Its route's window, more than zero.
    pub context_limit: u64,
}

/// Whether a turn's usage has a price. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Priced {
    /// Every invocation had a cost, and the turn's is their sum.
    Priced,
    /// Some invocation's deployment declared no price, so the turn has none:
    /// shown as "not priced", never as zero.
    Unpriced,
    /// Its calls were covered by the plan of the account they were made
    /// with (`PLAN`).
    Plan,
}

impl Priced {
    /// Every member, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Priced, Self::Unpriced, Self::Plan]
    }

    /// Whether one invocation's `usage` has a price: [`Self::Plan`] for a
    /// call its account's plan covered, [`Self::Priced`] for one with a
    /// cost, the provider's or the host's from the deployment's prices, and
    /// [`Self::Unpriced`] for one with none, whatever its tokens.
    #[must_use]
    pub fn of(usage: &crate::inference::Usage) -> Self {
        match (usage.cost_source, usage.cost_micros) {
            (Some(crate::inference::CostSource::Plan), _) => Self::Plan,
            (_, Some(_)) => Self::Priced,
            (_, None) => Self::Unpriced,
        }
    }

    /// Whether calls of `self` and of `other`, together, have a price.
    ///
    /// A turn mixing a plan, priced and unpriced calls is classed so: one
    /// call with no price leaves the whole with none, so a sum missing a part
    /// is never shown as the cost; calls on a plan and calls with a cost
    /// together have one, the plan's share being zero, which is what it cost;
    /// only calls all on a plan are the plan's.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unpriced, _) | (_, Self::Unpriced) => Self::Unpriced,
            (Self::Priced, _) | (_, Self::Priced) => Self::Priced,
            (Self::Plan, Self::Plan) => Self::Plan,
        }
    }
}

/// Why a daemon did not continue an interrupted task by itself, as
/// `task.continuation.held` records it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContinuationHeldReason {
    /// Its host was down for an hour or more, so the intent is stale and the
    /// person decides.
    DownTooLong,
    /// Its latest turns were interrupted three times in a row (rule).
    InterruptedRepeatedly,
    /// Its interrupted turn began before the store was restored from a
    /// backup: the person went back on purpose, and what the turn acted on
    /// has moved. Judged before the count and the hour.
    Restored,
}

impl ContinuationHeldReason {
    /// Every member, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::DownTooLong,
            Self::InterruptedRepeatedly,
            Self::Restored,
        ]
    }
}

/// Redact `text` and keep it to `chars` characters, the last of them `…`
/// when it was cut.
fn bounded_words(text: &str, chars: usize) -> String {
    let redacted = crate::secret::redact(text);
    match redacted.char_indices().nth(chars.saturating_sub(1)) {
        Some((at, _)) if redacted[at..].chars().nth(1).is_some() => {
            format!("{}…", &redacted[..at])
        }
        _ => redacted.into_owned(),
    }
}

impl TurnEnding {
    /// The most characters a turn's `detail` records.
    ///
    /// **Provisional**: a reason in words is a sentence or two; the provider's
    /// own message rides on each attempt, kept to its own bound, so the record
    /// is never refused for its size.
    pub const DETAIL_CHARS: usize = 1_000;

    /// The most attempts an ending names: the chain's own bound of six.
    pub const ATTEMPTS: usize = 6;

    /// An ending saying `detail`, redacted and kept to
    /// [`Self::DETAIL_CHARS`], with no attempts and no host's last sign of
    /// life.
    #[must_use]
    pub fn new(detail: &str) -> Self {
        Self {
            detail: bounded_words(detail, Self::DETAIL_CHARS),
            attempts: Vec::new(),
            host_last_alive_at: None,
            bound: None,
        }
    }

    /// Refuse an ending that does not say why within its bounds: an empty
    /// or overlong detail, more than [`Self::ATTEMPTS`] attempts, or an
    /// attempt of its own that does not hold.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        if self.detail.trim().is_empty() {
            return Err(crate::error::DomainError::Empty {
                field: "TurnEnding.detail",
            });
        }
        let chars = self.detail.chars().count();
        if chars > Self::DETAIL_CHARS {
            return Err(crate::error::DomainError::TooLarge {
                field: "TurnEnding.detail",
                limit: Self::DETAIL_CHARS as u64,
                actual: chars as u64,
            });
        }
        if self.attempts.len() > Self::ATTEMPTS {
            return Err(crate::error::DomainError::TooLarge {
                field: "TurnEnding.attempts",
                limit: Self::ATTEMPTS as u64,
                actual: self.attempts.len() as u64,
            });
        }
        self.attempts.iter().try_for_each(TurnAttempt::validate)
    }
}

impl TurnAttempt {
    /// The most characters an attempt's `message` records.
    ///
    /// **Provisional**: enough for a provider's error line, and six of them
    /// stay well within an event's bound.
    pub const MESSAGE_CHARS: usize = 300;

    /// The longest host an attempt names, DNS's own bound.
    pub const HOST_BYTES: usize = 253;

    /// An attempt of `deployment`, its `message` redacted and kept to
    /// [`Self::MESSAGE_CHARS`].
    #[must_use]
    pub fn new(
        deployment_id: DeploymentId,
        deployment: &str,
        endpoint_host: Option<&str>,
        error_class: crate::inference::RetryReason,
        message: Option<&str>,
    ) -> Self {
        Self {
            deployment_id,
            deployment: deployment.to_owned(),
            endpoint_host: endpoint_host.map(str::to_owned),
            error_class,
            message: message
                .filter(|m| !m.trim().is_empty())
                .map(|m| bounded_words(m, Self::MESSAGE_CHARS)),
        }
    }

    /// Refuse an attempt that names no deployment, whose host is more than a
    /// host (anything but a name's letters, digits, hyphens, dots and
    /// underscores, or an address's colons and brackets, so never a path, a
    /// query or a user part), or whose message passes its bound.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        if self.deployment.trim().is_empty() {
            return Err(crate::error::DomainError::Empty {
                field: "TurnAttempt.deployment",
            });
        }
        if let Some(host) = &self.endpoint_host
            && (host.is_empty()
                || host.len() > Self::HOST_BYTES + 2
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.:[]_".contains(&b)))
        {
            return Err(crate::error::DomainError::Malformed {
                field: "TurnAttempt.endpoint_host",
                reason: "an attempt names its endpoint's host alone, never a path, a query or a \
                         credential",
            });
        }
        if let Some(message) = &self.message {
            let chars = message.chars().count();
            if chars > Self::MESSAGE_CHARS {
                return Err(crate::error::DomainError::TooLarge {
                    field: "TurnAttempt.message",
                    limit: Self::MESSAGE_CHARS as u64,
                    actual: chars as u64,
                });
            }
        }
        Ok(())
    }
}

impl TurnUsage {
    /// Refuse a usage whose cost and price disagree, or whose window is
    /// empty: a cost exactly when it is [`Priced::Priced`], and a context's
    /// limit more than zero.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        if self.cost_micros.is_some() != (self.priced == Priced::Priced) {
            return Err(crate::error::DomainError::Malformed {
                field: "TurnUsage.cost_micros",
                reason: "a turn has a cost exactly when it is priced",
            });
        }
        if self.context.is_some_and(|fill| fill.context_limit == 0) {
            return Err(crate::error::DomainError::Malformed {
                field: "TurnUsage.context",
                reason: "a route's window is more than zero tokens",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_outlives_its_clients_by_default() {
        // Expressed as a default rather than a convention.
        assert_eq!(SessionLifecycle::default(), SessionLifecycle::HostOwned);
    }

    // A title is a line that can be read in a list, whoever gives it: nothing hidden in it, no break, no
    // longer than it may be, and cut between words; what says nothing is none.
    #[test]
    fn a_title_is_one_readable_line_of_bounded_length() {
        for (words, title) in [
            (
                "  the sign-in\n\tand its  waits ",
                Some("the sign-in and its waits"),
            ),
            ("safe\u{202E}gnp.exe\u{200B}", Some("safegnp.exe")),
            ("\u{1b}[2Jx", Some("[2Jx")),
            (" \n\u{200B} ", None),
            ("", None),
        ] {
            assert_eq!(title_of(words).as_deref(), title, "{words:?}");
        }
        let long = title_of(&"every word counts ".repeat(20)).unwrap();
        assert!(long.chars().count() <= MOST_TITLE, "{long}");
        assert!(
            long.ends_with("word\u{2026}")
                || long.ends_with("every\u{2026}")
                || long.ends_with("counts\u{2026}"),
            "{long}"
        );
        let unbroken = title_of(&"\u{e9}".repeat(300)).unwrap();
        assert_eq!(unbroken.chars().count(), MOST_TITLE);
        let exact = "a".repeat(MOST_TITLE);
        assert_eq!(title_of(&exact), Some(exact));
    }

    // A first prompt is known by its first line that says something, without what marks it as a heading, a
    // quotation or code.
    #[test]
    fn a_prompt_is_called_by_its_first_line_that_says_something() {
        for (prompt, title) in [
            ("fix the login\nit times out", Some("fix the login")),
            (
                "\n\n## Fix the login\n\nIt times out.",
                Some("Fix the login"),
            ),
            ("> it said no\nwhy?", Some("it said no")),
            ("```rust\nfn main() {}\n```", Some("fn main() {}")),
            ("---\n???\nwhat is this", Some("what is this")),
            ("?!", None),
        ] {
            assert_eq!(title_of_prompt(prompt).as_deref(), title, "{prompt:?}");
        }
    }

    // What its person calls a session stands over its agent's word, and that over its first prompt's; each is
    // kept beneath the other. A fork is told from what it was forked from, once.
    #[test]
    fn a_session_is_called_what_its_person_says_before_anyone_else() {
        let mut title = SessionTitle::default();
        assert_eq!(title.called(), None);
        *title.of(TitleGiver::Prompt) = Some("fix it".to_owned());
        assert_eq!(title.called(), Some("fix it"));
        *title.of(TitleGiver::Agent) = Some("The login's timeout".to_owned());
        assert_eq!(title.called(), Some("The login's timeout"));
        *title.of(TitleGiver::Person) = Some("Login".to_owned());
        assert_eq!(title.called(), Some("Login"));
        let fork = title.clone().forked().forked();
        assert_eq!(fork.called(), Some("Login (fork)"));
        *title.of(TitleGiver::Person) = None;
        assert_eq!(
            title.clone().forked().called(),
            Some("The login's timeout (fork)")
        );
        *title.of(TitleGiver::Agent) = Some("a".repeat(MOST_TITLE));
        let long = title.forked();
        assert_eq!(long.called().unwrap().chars().count(), MOST_TITLE);
        assert!(long.called().unwrap().ends_with("\u{2026} (fork)"));
        assert_eq!(SessionTitle::default().forked(), SessionTitle::default());
    }

    #[test]
    fn only_the_paused_part_of_an_interval_is_left_out_of_its_time() {
        // A pause before the interval, one straddling either end, and one still
        // running each count only for what lies within it.
        let at = |seconds: i128| Timestamp::from_unix_nanos(seconds * 1_000_000_000).unwrap();
        let spans = [
            (at(0), Some(at(5))),
            (at(8), Some(at(12))),
            (at(20), Some(at(25))),
            (at(28), None),
        ];
        assert_eq!(paused_ms(&spans, at(10), at(30)), 2_000 + 5_000 + 2_000);
        assert_eq!(paused_ms(&spans, at(5), at(8)), 0, "between pauses");
        assert_eq!(paused_ms(&[], at(0), at(30)), 0);
        assert_eq!(
            paused_ms(&[(at(28), None)], at(0), at(40)),
            12_000,
            "a pause not yet resumed runs to the end of the interval"
        );
    }

    #[test]
    fn a_budget_or_policy_stop_never_becomes_an_ordinary_failure() {
        // The three share a status and must stay distinguishable. If this
        // fails, the ledger has lost the only thing that told a resource
        // ceiling from a broken turn. An interruption joins them: its host
        // died, and the task resumes, which a failure's does not.
        for stopped in [
            LoopOutcome::BudgetExhausted,
            LoopOutcome::PolicyBlocked,
            LoopOutcome::Interrupted,
        ] {
            assert_eq!(stopped.turn_status(), TurnStatus::Failed);
            assert_ne!(stopped, LoopOutcome::Failed);
        }
        assert_ne!(LoopOutcome::BudgetExhausted, LoopOutcome::PolicyBlocked);
    }

    #[test]
    fn turn_completion_and_task_completion_stay_distinct() {
        // A final message does not complete a task.
        assert_eq!(
            LoopOutcome::TurnComplete.turn_status(),
            TurnStatus::Completed
        );
        assert_eq!(
            LoopOutcome::TaskComplete.turn_status(),
            TurnStatus::Completed
        );
        assert_ne!(LoopOutcome::TurnComplete, LoopOutcome::TaskComplete);
    }

    #[test]
    fn only_waiting_leaves_the_loop_running() {
        assert!(!LoopOutcome::Waiting.is_terminal());
        for terminal in [
            LoopOutcome::TurnComplete,
            LoopOutcome::TaskComplete,
            LoopOutcome::Cancelled,
            LoopOutcome::Failed,
            LoopOutcome::BudgetExhausted,
            LoopOutcome::PolicyBlocked,
        ] {
            assert!(terminal.is_terminal());
        }
    }

    #[test]
    fn every_loop_outcome_round_trips() {
        for outcome in LoopOutcome::all() {
            let json = serde_json::to_string(outcome).unwrap();
            assert_eq!(
                &serde_json::from_str::<LoopOutcome>(&json).unwrap(),
                outcome
            );
        }
        assert_eq!(LoopOutcome::all().len(), 9, "this list is closed");
    }

    #[test]
    fn every_session_state_round_trips() {
        for status in SessionStatus::all() {
            let json = serde_json::to_string(status).unwrap();
            assert_eq!(
                &serde_json::from_str::<SessionStatus>(&json).unwrap(),
                status
            );
        }
        assert_eq!(SessionStatus::all().len(), 7, "this list is closed");
    }

    #[test]
    fn only_a_started_session_not_already_archived_may_be_archived() {
        // An archive keeps the status it overwrites, and unarchiving restores
        // it, so archiving an archived session would lose the status it came
        // from.
        for status in SessionStatus::all() {
            assert_eq!(
                status.may_be_archived(),
                !matches!(status, SessionStatus::Created | SessionStatus::Archived),
                "{status:?}"
            );
        }
    }

    #[test]
    fn a_session_written_before_archived_from_existed_still_reads() {
        // An added optional field needs no new version.
        let session = Session {
            id: SessionId::generate(),
            principal_id: PrincipalId::generate(),
            root_agent_id: None,
            status: SessionStatus::Active,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: None,
            fork_cursor: None,
            current_task_id: None,
            active_worker_id: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            route_pin: None,
            reasoning: None,
            archived_from: None,
            version: 1,
            speed: None,
            title: None,
        };
        let mut value = serde_json::to_value(&session).unwrap();
        value.as_object_mut().unwrap().remove("archived_from");
        assert_eq!(serde_json::from_value::<Session>(value).unwrap(), session);
    }

    #[test]
    fn every_person_question_state_round_trips() {
        for status in PersonQuestionStatus::all() {
            let json = serde_json::to_string(status).unwrap();
            assert_eq!(
                &serde_json::from_str::<PersonQuestionStatus>(&json).unwrap(),
                status
            );
        }
        assert_eq!(
            serde_json::to_value(PersonQuestionStatus::Withdrawn).unwrap(),
            "WITHDRAWN"
        );
        assert_eq!(PersonQuestionStatus::all().len(), 3, "this list is closed");
    }

    fn attempt() -> TurnAttempt {
        TurnAttempt::new(
            DeploymentId::generate(),
            "box",
            Some("127.0.0.1"),
            crate::inference::RetryReason::Network,
            Some("connection refused"),
        )
    }

    fn usage(priced: Priced, cost: Option<u64>) -> TurnUsage {
        TurnUsage {
            input_tokens: 12_300,
            output_tokens: 1_100,
            reasoning_tokens: None,
            thinking_tokens: None,
            cached_input_tokens: Some(8_000),
            cache_write_tokens: None,
            cost_micros: cost,
            priced,
            invocations: 2,
            context: Some(ContextFill {
                input_tokens: 68_000,
                context_limit: 200_000,
            }),
        }
    }

    // A turn's ending says why in words within its bound, names at most the
    // chain's six attempts, each message within its own, and passes everything
    // it records through `redact`.
    #[test]
    fn a_turn_ending_says_why_within_its_bounds_and_never_a_secret() {
        let ending = TurnEnding::new("the provider failed on box (127.0.0.1): connection refused");
        assert!(ending.validate().is_ok());
        let long = TurnEnding::new(&"x".repeat(TurnEnding::DETAIL_CHARS + 50));
        assert_eq!(long.detail.chars().count(), TurnEnding::DETAIL_CHARS);
        assert!(long.detail.ends_with('…'));
        assert!(long.validate().is_ok());
        let exact = TurnEnding::new(&"y".repeat(TurnEnding::DETAIL_CHARS));
        assert!(
            !exact.detail.ends_with('…'),
            "a detail within its bound is whole"
        );
        let mut over = TurnEnding::new("why");
        over.detail = "z".repeat(TurnEnding::DETAIL_CHARS + 1);
        assert!(over.validate().is_err());
        assert!(
            TurnEnding::new("  ").validate().is_err(),
            "an ending says why"
        );

        let key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
        let told = TurnEnding::new(&format!("refused with {key}"));
        assert!(!told.detail.contains(key), "{}", told.detail);
        let attempt = TurnAttempt::new(
            DeploymentId::generate(),
            "anthropic",
            Some("api.anthropic.com"),
            crate::inference::RetryReason::Authentication,
            Some(&format!("{key} {}", "m".repeat(400))),
        );
        let message = attempt.message.as_deref().unwrap();
        assert!(!message.contains(key), "{message}");
        assert_eq!(message.chars().count(), TurnAttempt::MESSAGE_CHARS);
        assert!(attempt.validate().is_ok());
        assert_eq!(
            TurnAttempt::new(
                DeploymentId::generate(),
                "box",
                None,
                crate::inference::RetryReason::Unknown,
                Some("   ")
            )
            .message,
            None,
            "no message where there was none"
        );

        let mut six = TurnEnding::new("every deployment failed");
        six.attempts = vec![attempt.clone(); TurnEnding::ATTEMPTS];
        assert!(six.validate().is_ok());
        six.attempts.push(attempt);
        assert!(six.validate().is_err(), "at most the chain's six");
    }

    // An attempt names its deployment and its endpoint's host alone, never a
    // path, a query or a credential, and its message within its bound.
    #[test]
    fn an_attempt_names_its_endpoints_host_and_never_a_path_or_a_credential() {
        let named = |host: &str| {
            let mut a = attempt();
            a.endpoint_host = Some(host.into());
            a.validate()
        };
        for host in [
            "127.0.0.1",
            "api.openai.com",
            "[::1]",
            "local_box",
            "llama-cpp.lan",
        ] {
            assert!(named(host).is_ok(), "{host}");
        }
        for host in [
            "",
            "api.openai.com/v1/chat",
            "host?key=1",
            "user:pass@host",
            "host#frag",
            "two words",
            "line\nbreak",
            &"h".repeat(TurnAttempt::HOST_BYTES + 3),
        ] {
            assert!(named(host).is_err(), "{host:?}");
        }
        let mut nameless = attempt();
        nameless.deployment = " ".into();
        assert!(nameless.validate().is_err());
        let mut long = attempt();
        long.message = Some("q".repeat(TurnAttempt::MESSAGE_CHARS + 1));
        assert!(long.validate().is_err());
    }

    // A turn has a cost exactly when it is priced, never a cost of zero for one
    // that is not, and a route's window is more than nothing; `priced` and the
    // reasons a task is held keep their three spellings each.
    #[test]
    fn a_turns_usage_has_a_cost_exactly_when_it_is_priced() {
        assert!(usage(Priced::Priced, Some(42)).validate().is_ok());
        assert!(usage(Priced::Unpriced, None).validate().is_ok());
        assert!(usage(Priced::Plan, None).validate().is_ok());
        assert!(usage(Priced::Priced, None).validate().is_err());
        assert!(usage(Priced::Unpriced, Some(0)).validate().is_err());
        assert!(usage(Priced::Plan, Some(0)).validate().is_err());
        let mut empty = usage(Priced::Unpriced, None);
        empty.context = Some(ContextFill {
            input_tokens: 1,
            context_limit: 0,
        });
        assert!(empty.validate().is_err());
        for (priced, spelled) in [
            (Priced::Priced, "PRICED"),
            (Priced::Unpriced, "UNPRICED"),
            (Priced::Plan, "PLAN"),
        ] {
            assert_eq!(serde_json::to_value(priced).unwrap(), spelled);
        }
        for (reason, spelled) in [
            (ContinuationHeldReason::DownTooLong, "DOWN_TOO_LONG"),
            (
                ContinuationHeldReason::InterruptedRepeatedly,
                "INTERRUPTED_REPEATEDLY",
            ),
            (ContinuationHeldReason::Restored, "RESTORED"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), spelled);
            assert_eq!(
                serde_json::from_value::<ContinuationHeldReason>(serde_json::json!(spelled))
                    .unwrap(),
                reason
            );
        }
        assert!(serde_json::from_value::<Priced>(serde_json::json!("FREE")).is_err());
        // Absent counts are left out, so they read back as not reported.
        let text = serde_json::to_string(&usage(Priced::Unpriced, None)).unwrap();
        assert!(
            !text.contains("reasoning_tokens") && !text.contains("cost_micros"),
            "{text}"
        );
        let back: TurnUsage = serde_json::from_str(&text).unwrap();
        assert_eq!(back, usage(Priced::Unpriced, None));
    }
}
