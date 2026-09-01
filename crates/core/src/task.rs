//! Tasks, constraints, and plans (–).
//!
//! (both `LOCKED`): `TaskState` is the shared, durable coordination truth. An
//! agent must not reconstruct operational state from natural-language
//! transcript, and agent working memory must never become a second
//! authoritative source for coordination truth.
//!
//! Plans and constraints with operational significance have structured
//! representation **outside** raw chat history, so that compaction cannot
//! destroy them.

use serde::{Deserialize, Serialize};

use crate::authority::Authority;
use crate::ids::{AgentId, EventId, SessionId, TaskConstraintId, TaskId};
use crate::time::Timestamp;

/// Lifecycle of a task.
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
}

/// A durable responsibility contract.
///
/// Tasks form a tree that is independent from the transcript, and a child task
/// may outlive the model invocation that created it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Lifecycle state.
    pub status: TaskStatus,
    /// When the task was created.
    pub created_at: Timestamp,
    /// When the task last changed.
    pub updated_at: Timestamp,
    /// When the task finished, if it has.
    pub completed_at: Option<Timestamp>,
    /// Optimistic concurrency version.
    pub version: u64,
    // Domain model also gives a task a `context_spec`, `capability_request`,
    // `workspace_spec`, `budget`, and `result_schema`. Those are the delegation
    // contract — what a *parent* hands a child — and none of them has a settled
    // shape. They are absent rather than stubbed so that nothing starts
    // depending on a guess.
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

/// A structured restriction that must survive context compaction.
///
/// Constraints are not merely prose notes: each carries the event that
/// established it and the [`Authority`] behind it, so the runtime can tell a
/// user instruction from a model's inference.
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
    pub authority: Authority,
    /// Whether it currently binds.
    pub status: TaskConstraintStatus,
    /// When it was established.
    pub created_at: Timestamp,
    /// When it stops binding, if it does.
    pub expires_at: Option<Timestamp>,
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
    /// How the step is verified, when it is.
    pub verification: Option<String>,
}

/// Structured operational intent for a task.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_states_are_exactly_the_finished_ones() {
        assert!(TaskStatus::Completed.is_terminal());
        assert!(TaskStatus::Failed.is_terminal());
        assert!(TaskStatus::Cancelled.is_terminal());
        assert!(!TaskStatus::Running.is_terminal());
        assert!(!TaskStatus::Blocked.is_terminal());
    }
}
