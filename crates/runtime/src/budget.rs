//! Bounding a runaway loop.
//!
//! "The runtime must bound runaway loops." Budgets may limit model calls, tool
//! calls, wall time, cost, and no-progress iterations, ends with the rule this
//! module exists for: "Do not silently burn unlimited budget."
//!
//! Exhausting a bound is [`LoopOutcome::BudgetExhausted`] and not
//! [`LoopOutcome::Failed`]: the work was not wrong, it was stopped, and the
//! same continuation may proceed under a larger allocation.
//!
//! # Where the durable half is
//!
//! [`oath_core::budget::ResourceLimits`] is the durable vocabulary. Every
//! agent's budget is stored: the root's holds the per-turn limits the host
//! configures, with [`ROOT_MAX_CHILDREN`] and [`ROOT_MAX_RUNNING_CHILDREN`];
//! what an agent spent is read from the ledger, never stored as a counter.
//!
//! No-progress iterations have no `ResourceLimits` field and live here: the
//! bound does not model it.

use oath_core::budget::ResourceLimits;
use oath_core::session::LoopOutcome;

/// The bounds one turn runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnLimits {
    /// Durable-shaped limits: model calls, wall time, cost.
    pub resources: ResourceLimits,
    /// The most tool calls one turn may make.
    ///
    /// **Provisional.** The design names the bound and no document names the
    /// number.
    pub max_tool_calls: Option<u64>,
    /// How many consecutive iterations may pass without task state changing.
    ///
    /// **Provisional.** The design lists "no task-state delta across N
    /// iterations" as a no-progress signal and does not fix N.
    pub max_no_progress_iterations: Option<u32>,
}

/// The most children one task may delegate over its life. **Provisional**:
/// enough for a fan-out of a few, an implementer and a verifier or two. A
/// session's root budget stored the four it was stored.
pub const ROOT_MAX_CHILDREN: u32 = 6;

/// The most children of one task running at once; more are queued in
/// admission order. **Provisional**: enough for a fan-out of a few, and well
/// below most model rate limits. A root budget stored the one it was stored
/// with.
pub const ROOT_MAX_RUNNING_CHILDREN: u32 = 3;

/// How many model invocations, of every agent of every session, the host
/// has in flight at once; the rest wait. **Provisional**: enough for three
/// children and a root, and a bound on what a burst of children sends a
/// provider at once. A waiting agent holds none.
pub const HOST_MODEL_SLOTS: usize = 4;

impl TurnLimits {
    /// The durable limits a root agent's budget records: these per-turn limits,
    /// tool calls among them, and the bounds on its children.
    #[must_use]
    pub fn root_budget(self) -> ResourceLimits {
        ResourceLimits {
            max_tool_calls: self.resources.max_tool_calls.or(self.max_tool_calls),
            max_children: Some(ROOT_MAX_CHILDREN),
            max_concurrency: Some(ROOT_MAX_RUNNING_CHILDREN),
            ..self.resources
        }
    }
}

impl Default for TurnLimits {
    /// Bounds that let ordinary work finish and stop a loop that will not.
    ///
    /// **Provisional**, all of them. Sixteen model calls is several rounds of
    /// look-edit-test with room to recover from a mistake; sixty-four tool calls
    /// is more than any of those rounds needs. Wall time and cost are unset
    /// because has neither a scheduler to enforce the first nor a price list to
    /// evaluate the second, and an unset limit is honest where a guessed one
    /// would look like policy.
    fn default() -> Self {
        Self {
            resources: ResourceLimits {
                max_calls: Some(16),
                ..ResourceLimits::default()
            },
            max_tool_calls: Some(64),
            max_no_progress_iterations: Some(8),
        }
    }
}

/// What a turn has spent so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TurnSpend {
    /// Model invocations started.
    pub model_calls: u64,
    /// Tool calls dispatched.
    pub tool_calls: u64,
    /// Input tokens reported or estimated.
    pub input_tokens: u64,
    /// Output tokens reported or estimated.
    pub output_tokens: u64,
    /// Cost in micro-units, where the provider reported any.
    pub cost_micros: u64,
    /// Consecutive iterations that changed no task state.
    pub no_progress_iterations: u32,
    /// Sends to remote agents started: a delegation, or an answer to a
    /// remote task's question. A child makes none, since children have no
    /// extensions.
    pub external_calls: u64,
}

/// Which bound stopped the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{bound} reached its limit of {limit} at {spent}")]
pub struct BudgetExhausted {
    /// The bound's name, for the record.
    pub bound: &'static str,
    /// What the limit was.
    pub limit: u64,
    /// What had been spent when it was reached.
    pub spent: u64,
}

impl BudgetExhausted {
    /// The loop outcome this produces.
    ///
    /// Always [`LoopOutcome::BudgetExhausted`], never
    /// [`LoopOutcome::Failed`]: the two collapsing, and this is the only place
    /// the loop turns a spent budget into an outcome.
    #[must_use]
    pub const fn outcome(&self) -> LoopOutcome {
        LoopOutcome::BudgetExhausted
    }
}

/// Nothing spent.
const NOTHING: TurnSpend = TurnSpend {
    model_calls: 0,
    tool_calls: 0,
    input_tokens: 0,
    output_tokens: 0,
    cost_micros: 0,
    no_progress_iterations: 0,
    external_calls: 0,
};

/// A turn's budget: its limits, and what it has spent.
#[derive(Debug, Clone, Copy)]
pub struct TurnBudget {
    limits: TurnLimits,
    spend: TurnSpend,
    /// What this turn's children hold of it: what each that ended spent,
    /// and all of what each still running was given. It comes out of the
    /// turn's limits as the turn's own spend does.
    delegated: TurnSpend,
}

impl TurnBudget {
    /// A budget under `limits` that has already spent `spend`: a turn resumed
    /// after waiting goes on spending from where it stopped, not from nothing.
    #[must_use]
    pub const fn resumed(limits: TurnLimits, spend: TurnSpend) -> Self {
        Self {
            limits,
            spend,
            delegated: NOTHING,
        }
    }

    /// Account for what this turn's children hold of it, replacing what was
    /// accounted before.
    pub const fn set_delegated(&mut self, delegated: TurnSpend) {
        self.delegated = delegated;
    }

    /// A budget under `limits`, with nothing spent.
    #[must_use]
    pub const fn new(limits: TurnLimits) -> Self {
        Self {
            limits,
            spend: NOTHING,
            delegated: NOTHING,
        }
    }

    /// What has been spent.
    #[must_use]
    pub const fn spend(&self) -> TurnSpend {
        self.spend
    }

    /// The limits in force.
    #[must_use]
    pub const fn limits(&self) -> TurnLimits {
        self.limits
    }

    /// Account for one model invocation about to start.
    ///
    /// Checked *before* the call rather than after, because a budget that stops
    /// a turn only once the expensive thing has happened is a bound on
    /// bookkeeping rather than on spend.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] when the model-call limit is reached.
    pub fn charge_model_call(&mut self) -> Result<(), BudgetExhausted> {
        let spent = self
            .spend
            .model_calls
            .saturating_add(self.delegated.model_calls);
        if let Some(limit) = self.limits.resources.max_calls
            && spent >= limit
        {
            return Err(BudgetExhausted {
                bound: "model calls",
                limit,
                spent,
            });
        }
        self.spend.model_calls += 1;
        Ok(())
    }

    /// Account for one tool call about to be dispatched.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] when the tool-call limit is reached.
    pub fn charge_tool_call(&mut self) -> Result<(), BudgetExhausted> {
        let spent = self
            .spend
            .tool_calls
            .saturating_add(self.delegated.tool_calls);
        if let Some(limit) = self.limits.max_tool_calls
            && spent >= limit
        {
            return Err(BudgetExhausted {
                bound: "tool calls",
                limit,
                spent,
            });
        }
        self.spend.tool_calls += 1;
        Ok(())
    }

    /// Account for one send to a remote agent, about to start: refused once
    /// the turn's external-call limit, its root budget's
    /// `max_external_calls`, is reached. A remote task's tokens cannot be seen
    /// and are not charged.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] when the external-call limit is reached.
    pub fn charge_external_call(&mut self) -> Result<(), BudgetExhausted> {
        let spent = self.spend.external_calls;
        if let Some(limit) = self.limits.resources.max_external_calls
            && spent >= limit
        {
            return Err(BudgetExhausted {
                bound: "external calls",
                limit,
                spent,
            });
        }
        self.spend.external_calls += 1;
        Ok(())
    }

    /// Record what an invocation actually used.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] when a token or cost ceiling is now past.
    /// Reported after the fact by necessity: usage is not knowable until the
    /// provider says, so the ceiling stops the *next* call rather than the one
    /// that crossed it.
    pub fn record_usage(
        &mut self,
        usage: &oath_core::inference::Usage,
    ) -> Result<(), BudgetExhausted> {
        self.spend.input_tokens = self.spend.input_tokens.saturating_add(usage.input_tokens);
        self.spend.output_tokens = self.spend.output_tokens.saturating_add(usage.output_tokens);
        self.spend.cost_micros = self
            .spend
            .cost_micros
            .saturating_add(usage.cost_micros.unwrap_or(0));

        for (bound, limit, spent) in [
            (
                "input tokens",
                self.limits.resources.max_input_tokens,
                self.spend
                    .input_tokens
                    .saturating_add(self.delegated.input_tokens),
            ),
            (
                "output tokens",
                self.limits.resources.max_output_tokens,
                self.spend
                    .output_tokens
                    .saturating_add(self.delegated.output_tokens),
            ),
            (
                "cost",
                self.limits.resources.max_cost_micros,
                self.spend
                    .cost_micros
                    .saturating_add(self.delegated.cost_micros),
            ),
        ] {
            if let Some(limit) = limit
                && spent >= limit
            {
                return Err(BudgetExhausted {
                    bound,
                    limit,
                    spent,
                });
            }
        }
        Ok(())
    }

    /// Record whether the last iteration changed anything.
    ///
    /// "no task-state delta across N iterations". A loop calling the same tool
    /// and getting the same answer will otherwise run until its model budget is
    /// gone, which is a slower way to reach the same stop.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] when the no-progress limit is reached.
    pub fn record_progress(&mut self, made_progress: bool) -> Result<(), BudgetExhausted> {
        if made_progress {
            self.spend.no_progress_iterations = 0;
            return Ok(());
        }
        self.spend.no_progress_iterations += 1;
        if let Some(limit) = self.limits.max_no_progress_iterations
            && u64::from(self.spend.no_progress_iterations) >= u64::from(limit)
        {
            return Err(BudgetExhausted {
                bound: "iterations without progress",
                limit: u64::from(limit),
                spent: u64::from(self.spend.no_progress_iterations),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::inference::Usage;

    #[test]
    fn a_model_call_limit_stops_the_next_call_not_the_last_one() {
        // Charging before the call is the difference between a bound on spend
        // and a bound on bookkeeping.
        let mut budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits {
                max_calls: Some(2),
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        });
        assert!(budget.charge_model_call().is_ok());
        assert!(budget.charge_model_call().is_ok());
        let stopped = budget.charge_model_call().unwrap_err();
        assert_eq!(stopped.bound, "model calls");
        assert_eq!(stopped.limit, 2);
        assert_eq!(
            budget.spend().model_calls,
            2,
            "the refused call is not spent"
        );
    }

    #[test]
    fn exhaustion_is_never_an_ordinary_failure() {
        // And 20. The whole point of the outcome vocabulary.
        let exhausted = BudgetExhausted {
            bound: "model calls",
            limit: 1,
            spent: 1,
        };
        assert_eq!(exhausted.outcome(), LoopOutcome::BudgetExhausted);
        assert_ne!(exhausted.outcome(), LoopOutcome::Failed);
    }

    #[test]
    fn an_unset_limit_does_not_bound() {
        let mut budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits::default(),
            max_tool_calls: None,
            max_no_progress_iterations: None,
        });
        for _ in 0..1_000 {
            budget.charge_model_call().unwrap();
            budget.charge_tool_call().unwrap();
            budget.record_progress(false).unwrap();
        }
    }

    #[test]
    fn usage_accumulates_across_invocations() {
        let mut budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits {
                max_input_tokens: Some(100),
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        });
        let usage = Usage {
            input_tokens: 60,
            output_tokens: 10,
            ..Usage::default()
        };
        assert!(budget.record_usage(&usage).is_ok());
        let stopped = budget.record_usage(&usage).unwrap_err();
        assert_eq!(stopped.bound, "input tokens");
        assert_eq!(budget.spend().input_tokens, 120);
    }

    #[test]
    fn an_unreported_cost_is_zero_rather_than_a_guess() {
        // Usage's optional fields mean "not reported". Treating an absent cost
        // as an estimate would make a cost ceiling fire on invented numbers.
        let mut budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits {
                max_cost_micros: Some(1),
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        });
        assert!(budget.record_usage(&Usage::default()).is_ok());
        assert_eq!(budget.spend().cost_micros, 0);
    }

    #[test]
    fn progress_resets_the_no_progress_counter() {
        let mut budget = TurnBudget::new(TurnLimits {
            max_no_progress_iterations: Some(3),
            ..TurnLimits::default()
        });
        budget.record_progress(false).unwrap();
        budget.record_progress(false).unwrap();
        budget.record_progress(true).unwrap();
        assert_eq!(budget.spend().no_progress_iterations, 0);
        budget.record_progress(false).unwrap();
        budget.record_progress(false).unwrap();
        let stopped = budget.record_progress(false).unwrap_err();
        assert_eq!(stopped.bound, "iterations without progress");
    }

    #[test]
    fn the_default_limits_bound_every_axis_they_can_evaluate() {
        // An unbounded loop is the failure a budget exists to prevent, so the default
        // has to actually bound something.
        let limits = TurnLimits::default();
        assert!(limits.resources.max_calls.is_some());
        assert!(limits.max_tool_calls.is_some());
        assert!(limits.max_no_progress_iterations.is_some());
        assert_eq!(
            limits.resources.max_cost_micros, None,
            "there is no price list to evaluate a cost ceiling against"
        );
    }
}
