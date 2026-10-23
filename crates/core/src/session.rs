//! Sessions and turns.
//!
//! A session survives frontend disconnect. A session is **not** the raw
//! transcript; the transcript is a projection over the events associated with
//! the session.

use serde::{Deserialize, Serialize};

use crate::checkpoint::LedgerCursor;
use crate::ids::{AgentId, EventId, PrincipalId, SessionId, TaskId, TurnId, WorkerId};
use crate::time::Timestamp;

/// Lifecycle of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionStatus {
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
    /// Optimistic concurrency version.
    pub version: u64,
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
        for status in [
            SessionStatus::Created,
            SessionStatus::Active,
            SessionStatus::Paused,
            SessionStatus::Completed,
            SessionStatus::Failed,
            SessionStatus::Cancelled,
            SessionStatus::Archived,
        ] {
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(
                serde_json::from_str::<SessionStatus>(&json).unwrap(),
                status
            );
        }
    }
}
