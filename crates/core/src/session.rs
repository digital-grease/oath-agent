//! Sessions and turns.
//!
//! A session survives frontend disconnect. A session is **not** the raw
//! transcript; the transcript is a projection over the events associated with
//! the session.

use serde::{Deserialize, Serialize};

use crate::checkpoint::{GlobalSeqRange, LedgerCursor};
use crate::ids::{
    AgentId, EventId, PersonQuestionId, PrincipalId, SessionId, TaskId, TurnId, WorkerId,
};
use crate::time::Timestamp;

/// Lifecycle of a session.
///
/// this list is closed as built. A deleted session has no status: its row is
/// gone, and a [`SessionDeletion`] stands for it.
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
    /// The session this one was forked.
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
    /// The status an archived session was archived from, which an unarchive
    /// restores, since `ARCHIVED` overwrites it. Present exactly while the
    /// session is `ARCHIVED`, and absent from every record written.
    #[serde(default)]
    pub archived_from: Option<SessionStatus>,
    /// Optimistic concurrency version.
    pub version: u64,
}

/// What is left of a deleted session: its identity, who deleted it, when,
/// and the ranges of the ledger removed with it, and nothing it held.
///
/// The "history explicitly and permanently deleted": the record goes with its
/// history, and this tombstone is what lets `oath doctor` tell the gap a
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
    /// Memory proposals drawn from it, with the questions about their scope.
    pub memory_proposals: u64,
    /// Memories forgotten, their words purged and their identities kept,
    /// because the session was all their evidence.
    pub memories_forgotten: u64,
    /// Evidence the session gave memories that other evidence keeps.
    pub memory_evidence: u64,
    /// Tasks it sent remote agents.
    pub remote_tasks: u64,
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
/// bounded and inline. An answer grants nothing (invariant 10): an effect still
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

/// Lifecycle of a turn.
///
/// this list is closed. A turn has no pre-start state: a turn exists because a
/// continuation was scheduled.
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

/// Why an agent-loop continuation stopped.
///
/// this list is closed, and `adr/ -loop-termination-outcome.md` decides its
/// shape: an outcome is recorded **beside** a [`TurnStatus`], never as one.
///
/// The two answer different questions. [`TurnStatus`] says which lifecycle state
/// the turn reached; `LoopOutcome` says why the loop stopped. Collapsing them
/// would make [`LoopOutcome::BudgetExhausted`] and [`LoopOutcome::PolicyBlocked`]
/// indistinguishable from an ordinary failure, which the design forbids in as
/// many words.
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
    /// runtime failure (`LOCKED`). The provider answered, the invocation is
    /// `COMPLETED`, and the turn reached [`TurnStatus::Completed`]: nothing
    /// malfunctioned, and the answer was a declining to answer.
    ///
    /// Distinct from [`Self::PolicyBlocked`], which is *this host's* authority
    /// refusing an action, and from [`Self::Failed`], which is something not
    /// working. Collapsing any of the three into another would make a refusal
    /// look like an outage, the consequence: cycling models to obtain a
    /// different answer.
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
    /// The agent whose loop this turn is: set on every turn written on, the
    /// root's included, absent only on turns written before.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_outlives_its_clients_by_default() {
        // Expressed as a default rather than a convention.
        assert_eq!(SessionLifecycle::default(), SessionLifecycle::HostOwned);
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
        assert_eq!(
            LoopOutcome::all().len(),
            9,
            "this list is closed"
        );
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
        assert_eq!(
            SessionStatus::all().len(),
            7,
            "this list is closed"
        );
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
            archived_from: None,
            version: 1,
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
        assert_eq!(
            PersonQuestionStatus::all().len(),
            3,
            "this list is closed"
        );
    }
}
