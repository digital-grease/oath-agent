//! Hierarchical resource budgets.
//!
//! Agents cannot mint money, tokens, wall time, concurrency, external-call
//! budget, or child budget. A child allocation must be a subset of what the
//! parent still has available.

use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, BudgetId, SessionId, TaskId, TurnId};
use crate::time::Timestamp;

/// What a budget is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", content = "id")]
pub enum BudgetOwner {
    /// The whole session.
    Session(SessionId),
    /// One task.
    Task(TaskId),
    /// One agent instance.
    Agent(AgentId),
    /// One root turn: the allocation it was admitted with.
    Turn(TurnId),
}

/// A set of resource ceilings, one per field. `None` means "not constrained
/// at this level".
///
/// Absent limits do not widen a parent's limit: [`ResourceLimits::intersect`]
/// keeps the tighter of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ResourceLimits {
    /// Maximum spend in micro-units of the configured accounting currency.
    ///
    /// An integer unit avoids float drift when budgets are subdivided.
    pub max_cost_micros: Option<u64>,
    /// Maximum input tokens.
    pub max_input_tokens: Option<u64>,
    /// Maximum output tokens.
    pub max_output_tokens: Option<u64>,
    /// Maximum model invocations.
    pub max_calls: Option<u64>,
    /// Maximum tool calls.
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
    /// Maximum wall time in milliseconds.
    pub max_wall_time_ms: Option<u64>,
    /// Maximum direct children.
    pub max_children: Option<u32>,
    /// Maximum simultaneously running children.
    pub max_concurrency: Option<u32>,
    /// Maximum calls out to external systems.
    pub max_external_calls: Option<u64>,
}

macro_rules! tighter {
    ($a:expr, $b:expr) => {
        match ($a, $b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    };
}

impl ResourceLimits {
    /// The restrictive intersection of two limit sets.
    ///
    /// Mirrors the rule for authority: the tighter constraint wins, and an
    /// unset field never relaxes a set one.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        Self {
            max_cost_micros: tighter!(self.max_cost_micros, other.max_cost_micros),
            max_input_tokens: tighter!(self.max_input_tokens, other.max_input_tokens),
            max_output_tokens: tighter!(self.max_output_tokens, other.max_output_tokens),
            max_calls: tighter!(self.max_calls, other.max_calls),
            max_tool_calls: tighter!(self.max_tool_calls, other.max_tool_calls),
            max_wall_time_ms: tighter!(self.max_wall_time_ms, other.max_wall_time_ms),
            max_children: tighter!(self.max_children, other.max_children),
            max_concurrency: tighter!(self.max_concurrency, other.max_concurrency),
            max_external_calls: tighter!(self.max_external_calls, other.max_external_calls),
        }
    }

    /// Whether `self` permits everything `other` permits.
    ///
    /// Used to check that a proposed child allocation does not amplify a parent's
    /// authority over resources.
    #[must_use]
    pub fn permits_at_least(self, other: Self) -> bool {
        self.intersect(other) == other
    }
}

/// A resource allocation attached to a session, task, or agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Budget {
    /// Stable identity.
    pub id: BudgetId,
    /// What this budget belongs to.
    pub owner: BudgetOwner,
    /// The budget this was carved out of, if any.
    pub parent_budget_id: Option<BudgetId>,
    /// The ceilings.
    pub limits: ResourceLimits,
    /// How many iterations in a row may change nothing before the turn is
    /// stopped, for a root turn's allocation; absent on every other budget,
    /// whose agent runs within its host's bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_no_progress_iterations: Option<u32>,
    /// When the budget was allocated.
    pub created_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersection_takes_the_tighter_limit() {
        let parent = ResourceLimits {
            max_calls: Some(10),
            max_children: Some(4),
            ..Default::default()
        };
        let child = ResourceLimits {
            max_calls: Some(3),
            max_input_tokens: Some(100),
            ..Default::default()
        };
        let effective = parent.intersect(child);
        assert_eq!(effective.max_calls, Some(3));
        assert_eq!(
            effective.max_children,
            Some(4),
            "an unset child limit inherits the parent's"
        );
        assert_eq!(effective.max_input_tokens, Some(100));
    }

    #[test]
    fn a_child_cannot_mint_budget() {
        let parent = ResourceLimits {
            max_calls: Some(5),
            ..Default::default()
        };
        let greedy = ResourceLimits {
            max_calls: Some(50),
            ..Default::default()
        };
        assert!(!parent.permits_at_least(greedy));
        assert_eq!(parent.intersect(greedy).max_calls, Some(5));
    }

    #[test]
    fn an_unset_parent_limit_is_not_a_licence() {
        // A parent that sets no call limit still cannot be *widened* by a child;
        // intersection simply adopts whichever side is constrained.
        let parent = ResourceLimits::default();
        let child = ResourceLimits {
            max_calls: Some(7),
            ..Default::default()
        };
        assert_eq!(parent.intersect(child).max_calls, Some(7));
        assert!(parent.permits_at_least(child));
    }
}
