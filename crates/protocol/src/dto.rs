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

use oath_core::ids::{AgentId, ArtifactId, PrincipalId, SessionId, TaskId, TurnId};
use oath_core::session::Session;
use oath_core::task::{Task, TaskState as DomainTaskState};
use oath_core::time::Timestamp;

use crate::cursor::EventCursor;

/// A session's lifecycle, as the wire describes it.
///
/// A deliberate copy of [`oath_core::session::SessionStatus`] rather than a
/// re-export. A status vocabulary is not an identity value type; it is exactly
/// the semantics this projection exists to insulate. Sharing the domain enum
/// would put every future domain-internal state — a scheduler admission state,
/// say — onto a versioned public contract the moment it was added, and the
/// schema drift check would pass, because the regenerated file would be
/// "current".
///
/// The `From` impl below matches exhaustively, so adding a domain variant is a
/// compile error here and someone has to decide whether clients should see it.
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
/// A deliberate copy, for the reason given on [`SessionState`]. Note that the
/// domain type it copies is `oath_core::task::TaskStatus`, which lives on
/// `TaskState` rather than on `Task`; the name collision with the domain's own
/// `TaskState` is why that import is aliased above.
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
    /// When it was created.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

impl SessionSummary {
    /// Project a domain [`Session`] for a client.
    ///
    /// Note what is dropped: the optimistic-concurrency `version`, the active
    /// worker, and the fork event id. A client has no use for any of them, and
    /// publishing them would invite a client to reason about host internals.
    #[must_use]
    pub fn from_domain(session: &Session) -> Self {
        Self {
            session_id: session.id,
            principal_id: session.principal_id,
            status: session.status.into(),
            forked_from: session.parent_session_id,
            created_at: session.created_at,
            updated_at: session.updated_at,
        }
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
        }
    }
}

/// Token and cost totals for a session.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct UsageSummary {
    /// Total input tokens.
    pub input_tokens: u64,
    /// Total output tokens.
    pub output_tokens: u64,
    /// Total cost in micro-units of the accounting currency.
    pub cost_micros: u64,
    /// How many model invocations contributed.
    pub invocations: u64,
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
    /// Tasks currently in flight.
    pub active_tasks: Vec<TaskSummary>,
    /// Turn currently running, if any.
    pub current_turn_id: Option<TurnId>,
    /// Token and cost totals.
    pub usage: UsageSummary,
    /// The position the client should replay from.
    ///
    /// A client that already had a cursor gets replay up to here; one attaching
    /// fresh simply starts here.
    pub cursor: EventCursor,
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

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::session::SessionLifecycle;

    fn domain_session() -> Session {
        Session {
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
            active_tasks: Vec::new(),
            current_turn_id: None,
            usage: UsageSummary::default(),
            cursor: EventCursor::BEGINNING,
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert!(json.get("cursor").is_some());
        assert_eq!(
            serde_json::from_value::<SessionSnapshot>(json).unwrap(),
            snapshot
        );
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
