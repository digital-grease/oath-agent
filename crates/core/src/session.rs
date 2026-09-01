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
    /// Optimistic concurrency version.
    pub version: u64,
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
    /// Lifecycle state.
    pub status: TurnStatus,
    /// The event that triggered the continuation.
    pub trigger_event_id: EventId,
    /// When the turn began.
    pub started_at: Timestamp,
    /// When the turn ended, if it has.
    pub completed_at: Option<Timestamp>,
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
