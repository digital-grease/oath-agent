//! Bounding a runaway loop.
//!
//! "The runtime must bound runaway loops." Budgets may limit model calls, tool
//! calls, wall time, cost, and no-progress iterations, and the rule this
//! module exists for is "Do not silently burn unlimited budget."
//!
//! Exhausting a bound is [`LoopOutcome::BudgetExhausted`] and not
//! [`LoopOutcome::Failed`]: the work was not wrong, it was stopped, and the
//! same continuation may proceed under a larger allocation.
//!
//! # Where the durable half is
//!
//! [`oath_core::budget::ResourceLimits`] is the durable vocabulary. Every
//! agent's budget is stored: the root's holds the per-turn limits the host
//! configured when its session began, with [`ROOT_MAX_CHILDREN`] and
//! [`ROOT_MAX_RUNNING_CHILDREN`]; what an agent spent is read from the ledger,
//! never stored as a counter. A root's turn runs within its own allocation, a
//! budget of its own recorded with its `turn.started` from the host's limits
//! for its intent when it was admitted, and its children are carved from that,
//! its root's record's bounds on children kept (`crate::agents::AgentHost`'s
//! `in_force`): a person's `[turn]`, changed, holds every turn admitted after
//! the change, never one a reload or a restart resumes, and a session stored
//! under an earlier default of sixteen model calls is not held to them on a
//! host that lifted them. A turn recorded with no allocation, before turns
//! recorded theirs, runs within the host's limits now.
//!
//! No-progress iterations have no `ResourceLimits` field and live here: the
//! durable vocabulary does not model them.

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
/// session's root budget keeps the bound it was stored with: four, for one
/// stored under the earlier default.
pub const ROOT_MAX_CHILDREN: u32 = 6;

/// The most children of one task running at once; more are queued in
/// admission order. **Provisional**: enough for a fan-out of a few, and well
/// below most model rate limits. A root budget keeps the bound it was stored
/// with: one, for one stored under the earlier default.
pub const ROOT_MAX_RUNNING_CHILDREN: u32 = 3;

/// How many model invocations, of every agent of every session, the host
/// has in flight at once; the rest wait. **Provisional**: enough for three
/// children and a root, and a bound on what a burst of children sends a
/// provider at once. A waiting agent holds none.
pub const HOST_MODEL_SLOTS: usize = 4;

/// How many of the host's own calls that wait to be served at less are in flight at once, beside
/// [`HOST_MODEL_SLOTS`], of which they take none. **Provisional**.
pub const WAITING_SLOTS: usize = 2;

impl TurnLimits {
    /// What is left of these limits once `spent` and `ran_ms` of running
    /// time are taken from them: the allocation a continuation its host
    /// starts is admitted with, carved from its predecessor's. A dimension
    /// spent is left at zero, which stops the continuation before its first
    /// call; one unset stays unset. Its no-progress bound is its own, its count
    /// beginning again.
    #[must_use]
    pub fn left_after(self, spent: &TurnSpend, ran_ms: u64) -> Self {
        let less = |limit: Option<u64>, used: u64| limit.map(|l| l.saturating_sub(used));
        let tool_calls = less(
            self.resources.max_tool_calls.or(self.max_tool_calls),
            spent.tool_calls,
        );
        Self {
            resources: ResourceLimits {
                max_cost_micros: less(self.resources.max_cost_micros, spent.cost_micros),
                max_input_tokens: less(self.resources.max_input_tokens, spent.input_tokens),
                max_output_tokens: less(self.resources.max_output_tokens, spent.output_tokens),
                max_calls: less(self.resources.max_calls, spent.model_calls),
                max_tool_calls: tool_calls,
                max_wall_time_ms: less(self.resources.max_wall_time_ms, ran_ms),
                max_external_calls: less(self.resources.max_external_calls, spent.external_calls),
                ..self.resources
            },
            max_tool_calls: tool_calls,
            max_no_progress_iterations: self.max_no_progress_iterations,
        }
    }

    /// The durable limits a root turn's own budget records, its allocation:
    /// these limits, tool calls among them, and no bound on children, which
    /// stay its root's record's. Its no-progress bound is
    /// [`oath_core::budget::Budget::max_no_progress_iterations`].
    #[must_use]
    pub fn turn_budget(self) -> ResourceLimits {
        ResourceLimits {
            max_tool_calls: self.resources.max_tool_calls.or(self.max_tool_calls),
            max_children: None,
            max_concurrency: None,
            ..self.resources
        }
    }

    /// The limits a root turn runs within, read from its own budget: what
    /// [`TurnLimits::turn_budget`] recorded, and its no-progress bound.
    #[must_use]
    pub fn of_turn_budget(budget: &oath_core::budget::Budget) -> Self {
        Self {
            resources: budget.limits,
            max_tool_calls: budget.limits.max_tool_calls,
            max_no_progress_iterations: budget.max_no_progress_iterations,
        }
    }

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

/// The iterations without progress a turn may make before it is stopped,
/// unless `[turn] max_iterations_without_progress` says otherwise.
///
/// **Provisional**: eight is several tries at a step that keeps failing the
/// same way, and a model that repeats itself more than that is not going to
/// stop on its own.
pub const NO_PROGRESS_ITERATIONS: u32 = 8;

impl Default for TurnLimits {
    /// The bounds a turn a person watches runs within, unless their `[turn]`
    /// says otherwise: no limit on model or tool calls, and a stop once
    /// [`NO_PROGRESS_ITERATIONS`] iterations in a row have changed nothing.
    ///
    /// Made when the first real task, a look-edit-test fix of a small
    /// repository, stopped at the provisional sixteen model calls with its work
    /// half done. A person watches this turn and can stop it, and its spend is
    /// on their screen as it goes, so "do not silently burn unlimited budget"
    /// holds; what bounds a loop that will not end is the no-progress stop,
    /// which a loop repeating itself reaches. A turn that keeps making progress
    /// of a kind is the person's to stop, or to bound with `[turn]`. Wall time
    /// and cost stay unset, as before: an unset limit is honest where a guessed
    /// one would look like policy.
    ///
    /// A turn no person watches runs within [`TurnLimits::unattended`].
    fn default() -> Self {
        Self {
            resources: ResourceLimits::default(),
            max_tool_calls: None,
            max_no_progress_iterations: Some(NO_PROGRESS_ITERATIONS),
        }
    }
}

impl TurnLimits {
    /// The bounds a turn no person watches runs within, where its own
    /// configuration names none: evaluation's runs of a case, and the agents
    /// that propose, mine and judge for it. Nobody is there to stop such a
    /// turn, so it is bounded on every axis it can be evaluated on.
    ///
    /// **Provisional**, all of them, and the defaults every turn once ran
    /// within, unchanged, so evaluation's records stay comparable across the
    /// change that lifted a watched turn's limits. Sixteen model calls is
    /// several rounds of look-edit-test with room to recover from a mistake;
    /// sixty-four tool calls is more than any of those rounds needs.
    #[must_use]
    pub fn unattended() -> Self {
        Self {
            resources: ResourceLimits {
                max_calls: Some(16),
                ..ResourceLimits::default()
            },
            max_tool_calls: Some(64),
            max_no_progress_iterations: Some(NO_PROGRESS_ITERATIONS),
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
    /// remote task's question. A child makes none, since no remote agent is
    /// ever handed to a child.
    pub external_calls: u64,
}

/// Which bound stopped the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub struct BudgetExhausted {
    /// The bound's name, for the record.
    pub bound: &'static str,
    /// What the limit was.
    pub limit: u64,
    /// What had been spent when it was reached.
    pub spent: u64,
}

/// The bound on a turn's model calls, as a stop names it.
pub const MODEL_CALLS: &str = "model calls";

/// The bound on a turn's tool calls, as a stop names it.
pub const TOOL_CALLS: &str = "tool calls";

/// The bound on a turn's iterations without progress, as a stop names it.
pub const NO_PROGRESS: &str = "iterations without progress";

/// The bound on a root turn's running time, as a stop names it, in seconds.
pub const RUNNING_TIME: &str = "seconds of running time";

/// The bound on what a turn's models read, as a stop names it.
pub const INPUT_TOKENS: &str = "input tokens";

/// The bound on a turn's sends to remote agents, as a stop names it.
pub const EXTERNAL_CALLS: &str = "external calls";

/// The bound on what a turn's models write, as a stop names it.
pub const OUTPUT_TOKENS: &str = "output tokens";

/// The bound on what a turn costs, as a stop names it, in millionths of a dollar.
pub const COST: &str = "cost";

impl std::fmt::Display for BudgetExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            bound,
            limit,
            spent,
        } = self;
        if *bound == COST {
            let dollars = |micros: u64| {
                let cents = micros.div_ceil(10_000);
                format!("${}.{:02}", cents / 100, cents % 100)
            };
            return write!(
                f,
                "{bound} reached its limit of {} at {}",
                dollars(*limit),
                dollars(*spent)
            );
        }
        write!(f, "{bound} reached its limit of {limit} at {spent}")
    }
}

impl BudgetExhausted {
    /// Which bound it is, as a turn's ending records it.
    #[must_use]
    pub fn turn_bound(&self) -> Option<oath_core::session::TurnBound> {
        use oath_core::session::TurnBound as B;
        Some(match self.bound {
            MODEL_CALLS => B::ModelCalls,
            TOOL_CALLS => B::ToolCalls,
            NO_PROGRESS => B::NoProgress,
            RUNNING_TIME => B::RunningTime,
            INPUT_TOKENS => B::InputTokens,
            OUTPUT_TOKENS => B::OutputTokens,
            COST => B::Cost,
            EXTERNAL_CALLS => B::ExternalCalls,
            _ => return None,
        })
    }

    /// The `[turn]` key that sets this bound, for one a person's
    /// `config.toml` sets ([`crate::settings::TURN_KEYS`]); `None` for one
    /// only a delegation or an evaluation's case sets.
    #[must_use]
    pub fn setting(&self) -> Option<&'static str> {
        match self.bound {
            MODEL_CALLS => Some("max_model_calls"),
            TOOL_CALLS => Some("max_tool_calls"),
            NO_PROGRESS => Some("max_iterations_without_progress"),
            RUNNING_TIME => Some("max_running_minutes"),
            OUTPUT_TOKENS => Some("max_output_tokens"),
            COST => Some("max_cost"),
            _ => None,
        }
    }

    /// Why a person's turn stopped, and how they go on: another prompt,
    /// which starts a turn of its own within the same limits, and for a
    /// bound their `[turn]` sets, the key that raises it.
    #[must_use]
    pub fn for_person(&self) -> String {
        match self.setting() {
            Some(key) => format!(
                "{self}: send another prompt to go on, or raise `[turn] {key}` in your config.toml"
            ),
            None => format!("{self}: send another prompt to go on"),
        }
    }

    /// As [`BudgetExhausted::for_person`], for a root turn admitted as
    /// `intent`: an unattended one's bound is `[turn.unattended]`'s, or
    /// `[turn]`'s where `watched`, the person's `[turn]`, set the tighter
    /// value; `declared` false for a turn whose request said nothing of whether
    /// a person watches it, as a client older than its host says nothing.
    #[must_use]
    pub fn for_person_as(
        &self,
        intent: oath_core::session::TurnIntent,
        watched: &TurnLimits,
        declared: bool,
    ) -> String {
        if intent == oath_core::session::TurnIntent::Interactive {
            return self.for_person();
        }
        let Some(key) = self.setting() else {
            return format!("{self}: this turn ran unattended; send another prompt to go on");
        };
        let by_turn = match self.bound {
            MODEL_CALLS => watched.resources.max_calls,
            TOOL_CALLS => watched.max_tool_calls,
            NO_PROGRESS => watched.max_no_progress_iterations.map(u64::from),
            RUNNING_TIME => watched.resources.max_wall_time_ms.map(|ms| ms / 1000),
            _ => None,
        } == Some(self.limit);
        let table = if by_turn {
            "[turn]"
        } else {
            "[turn.unattended]"
        };
        let why = if declared {
            "this turn ran unattended"
        } else {
            "this turn ran unattended, since its request did not say a person watches it (a \
             client older than its host says nothing: restart it)"
        };
        format!(
            "{self}: {why}; send another prompt to go on, from the shell to run it watched, or \
             raise `{table} {key}` in your config.toml"
        )
    }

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
    /// For a root turn, the running time its wall-time limit is held to
    /// ([`TurnBudget::with_running`]); a child's is held by its timer.
    running: Option<Running>,
}

/// A root turn's running time: what it ran before this run, and when this
/// run began.
#[derive(Debug, Clone, Copy)]
struct Running {
    before_ms: u64,
    since: oath_core::time::Timestamp,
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
            running: None,
        }
    }

    /// This budget, holding a root turn's wall-time limit to its running
    /// time: `before_ms` it ran before this run, and from `since`, when this
    /// run began.
    #[must_use]
    pub const fn with_running(mut self, before_ms: u64, since: oath_core::time::Timestamp) -> Self {
        self.running = Some(Running { before_ms, since });
        self
    }

    /// Whether a root turn may start another call at `now`: refused once its
    /// running time reaches its wall-time limit. Checked before each model
    /// call and each tool call, as its other limits are, never by cancelling
    /// one in flight, so a turn overruns by at most the call it was in.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] once the limit is reached.
    pub fn check_running(&self, now: oath_core::time::Timestamp) -> Result<(), BudgetExhausted> {
        let (Some(limit), Some(running)) = (self.limits.resources.max_wall_time_ms, self.running)
        else {
            return Ok(());
        };
        let this_run =
            u64::try_from(((now.unix_nanos() - running.since.unix_nanos()) / 1_000_000).max(0))
                .unwrap_or(u64::MAX);
        let ran = running.before_ms.saturating_add(this_run);
        if ran >= limit {
            return Err(BudgetExhausted {
                bound: RUNNING_TIME,
                limit: limit / 1000,
                spent: ran / 1000,
            });
        }
        Ok(())
    }

    /// How much of its running time a root turn has left at `now`; nothing for
    /// one with no such limit, and for a child, whose timer holds its own.
    #[must_use]
    pub fn running_left(&self, now: oath_core::time::Timestamp) -> Option<std::time::Duration> {
        let (Some(limit), Some(running)) = (self.limits.resources.max_wall_time_ms, self.running)
        else {
            return None;
        };
        let ran = std::time::Duration::from_millis(running.before_ms)
            + now.saturating_duration_since(running.since);
        Some(std::time::Duration::from_millis(limit).saturating_sub(ran))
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
            running: None,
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
                bound: MODEL_CALLS,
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
                bound: TOOL_CALLS,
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
                bound: EXTERNAL_CALLS,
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
        // Every token sent, read from a cache and written to one as well as
        // fresh, as admission estimates the whole prompt.
        self.spend.input_tokens = self
            .spend
            .input_tokens
            .saturating_add(usage.sent_input_tokens());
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

    /// Whether the next call may be made, decided before it is: the most
    /// output it may produce, when a ceiling holds it below `output_limit`;
    /// or why not.
    ///
    /// Its output is held to what is left of the turn's output ceiling and,
    /// at `pricing`, to what is left of its cost ceiling once its input is
    /// paid for, each input token at the dearest of the fresh, cached and
    /// cache-write prices and each output token at the dearer of the output
    /// and reasoning prices. It is refused when what it would send, `input`, passes what is left of the input
    /// ceiling, or when no output is left under either. A call is otherwise known only once its usage is
    /// reported (`record_usage`), so this is what makes a turn's ceilings a bound on what it spends, to the
    /// host's estimate of what it sends.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExhausted`] for a call the ceilings would not cover.
    pub fn admit_call(
        &self,
        input: u64,
        output_limit: u64,
        pricing: Option<&oath_core::inference::Pricing>,
    ) -> Result<Option<u64>, BudgetExhausted> {
        let used = |own: u64, delegated: u64| own.saturating_add(delegated);
        let resources = &self.limits.resources;
        let input_used = used(self.spend.input_tokens, self.delegated.input_tokens);
        if let Some(limit) = resources.max_input_tokens
            && input_used.saturating_add(input) > limit
        {
            return Err(BudgetExhausted {
                bound: INPUT_TOKENS,
                limit,
                spent: input_used.saturating_add(input),
            });
        }
        let mut cap: Option<u64> = None;
        if let Some(limit) = resources.max_output_tokens {
            let output_used = used(self.spend.output_tokens, self.delegated.output_tokens);
            let left = limit.saturating_sub(output_used);
            if left == 0 {
                return Err(BudgetExhausted {
                    bound: OUTPUT_TOKENS,
                    limit,
                    spent: output_used,
                });
            }
            cap = Some(left);
        }
        if let (Some(limit), Some(pricing)) = (resources.max_cost_micros, pricing) {
            let cost_used = used(self.spend.cost_micros, self.delegated.cost_micros);
            // In millionths of a micro-unit, as prices are per million
            // tokens: exact, so rounding never lets a call pass the ceiling.
            let left = u128::from(limit.saturating_sub(cost_used)) * 1_000_000;
            // Every input token at the dearest its class can be, since the
            // provider decides after the call how much was read from its
            // cache or written to it.
            let inputs = u128::from(input) * u128::from(pricing.dearest_input_micros_per_mtok());
            let output_price = pricing.dearest_output_micros_per_mtok();
            let affordable = match left.checked_sub(inputs) {
                None => Some(0),
                Some(_) if output_price == 0 => None,
                Some(rest) => {
                    Some(u64::try_from(rest / u128::from(output_price)).unwrap_or(u64::MAX))
                }
            };
            if affordable == Some(0) {
                let worst = inputs
                    .saturating_add(u128::from(output_price))
                    .div_ceil(1_000_000);
                return Err(BudgetExhausted {
                    bound: COST,
                    limit,
                    spent: u64::try_from(u128::from(cost_used) + worst).unwrap_or(u64::MAX),
                });
            }
            if let Some(affordable) = affordable {
                cap = Some(cap.map_or(affordable, |cap| cap.min(affordable)));
            }
        }
        Ok(cap.map(|cap| cap.min(output_limit)))
    }

    /// The turn was given something new to work on: its count of steps that changed nothing
    /// begins again.
    pub(crate) fn is_moved(&mut self) {
        self.spend.no_progress_iterations = 0;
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
                bound: NO_PROGRESS,
                limit: u64::from(limit),
                spent: u64::from(self.spend.no_progress_iterations),
            });
        }
        Ok(())
    }

    /// Whether the iteration just recorded without progress is the one at
    /// half the no-progress bound, where the host tells the model to
    /// reassess before the bound stops the turn. True once in a run of
    /// iterations without progress, since progress starts the count again;
    /// never for a bound of one, which leaves no half to say it at, nor for a
    /// turn with no bound.
    ///
    /// **Provisional**: half the bound leaves the model the other half to
    /// change course in; the bound itself stays eight until live runs show
    /// where it stops too early or too late.
    #[must_use]
    pub fn reassess_due(&self) -> bool {
        let Some(limit) = self.limits.max_no_progress_iterations else {
            return false;
        };
        let half = limit / 2;
        half >= 1 && self.spend.no_progress_iterations == half
    }

    /// What of the turn's cost ceiling is left, in micro-units, what its children hold of
    /// it counted: `None` with no ceiling.
    #[must_use]
    pub fn cost_left_micros(&self) -> Option<u64> {
        let spent = self
            .spend
            .cost_micros
            .saturating_add(self.delegated.cost_micros);
        self.limits
            .resources
            .max_cost_micros
            .map(|limit| limit.saturating_sub(spent))
    }

    /// How many more tokens the turn's models may write, what its children hold of it
    /// counted: `None` with no limit.
    #[must_use]
    pub fn output_left(&self) -> Option<u64> {
        let written = self
            .spend
            .output_tokens
            .saturating_add(self.delegated.output_tokens);
        self.limits
            .resources
            .max_output_tokens
            .map(|limit| limit.saturating_sub(written))
    }

    /// How many more tool calls the turn's limit admits, what its children
    /// hold of it counted: `None` with no limit.
    #[must_use]
    pub fn tool_calls_left(&self) -> Option<u64> {
        let spent = self
            .spend
            .tool_calls
            .saturating_add(self.delegated.tool_calls);
        self.limits
            .max_tool_calls
            .map(|limit| limit.saturating_sub(spent))
    }

    /// How many more model calls the turn's limit admits, what its children
    /// hold of it counted: `None` with no limit.
    #[must_use]
    pub fn model_calls_left(&self) -> Option<u64> {
        let spent = self
            .spend
            .model_calls
            .saturating_add(self.delegated.model_calls);
        self.limits
            .resources
            .max_calls
            .map(|limit| limit.saturating_sub(spent))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::inference::Usage;

    // The host's note comes once, at half the no-progress bound, for a watched
    // turn and an unattended one alike, evaluation's among them; progress
    // starts the count, and the note with it, again.
    #[test]
    fn a_turn_is_told_to_reassess_once_at_half_its_no_progress_bound() {
        for limits in [TurnLimits::default(), TurnLimits::unattended()] {
            let mut budget = TurnBudget::new(limits);
            let mut due = Vec::new();
            for iteration in 1..NO_PROGRESS_ITERATIONS {
                budget.record_progress(false).unwrap();
                if budget.reassess_due() {
                    due.push(iteration);
                }
            }
            assert_eq!(due, vec![NO_PROGRESS_ITERATIONS / 2]);
            budget.record_progress(true).unwrap();
            assert!(!budget.reassess_due(), "progress is not a stall");
            for _ in 0..NO_PROGRESS_ITERATIONS / 2 {
                budget.record_progress(false).unwrap();
            }
            assert!(budget.reassess_due(), "a new run of stalls is told again");
        }
        let bounded = |limit| {
            let mut budget = TurnBudget::new(TurnLimits {
                max_no_progress_iterations: limit,
                ..TurnLimits::default()
            });
            (0..4)
                .filter(|_| budget.record_progress(false).is_ok() && budget.reassess_due())
                .count()
        };
        assert_eq!(bounded(Some(1)), 0, "a bound of one has no half");
        assert_eq!(bounded(Some(2)), 1);
        assert_eq!(bounded(None), 0, "a turn with no bound is never told");
    }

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
            bound: MODEL_CALLS,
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

    fn ceilings(input: u64, output: u64, cost: Option<u64>) -> TurnBudget {
        TurnBudget::new(TurnLimits {
            resources: ResourceLimits {
                max_input_tokens: Some(input),
                max_output_tokens: Some(output),
                max_cost_micros: cost,
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        })
    }

    fn priced(input: u64, output: u64) -> oath_core::inference::Pricing {
        oath_core::inference::Pricing {
            effective_from: oath_core::time::Timestamp::from_unix_nanos(0).unwrap(),
            input_micros_per_mtok: input,
            output_micros_per_mtok: output,
            cached_input_micros_per_mtok: None,
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        }
    }

    // (U3): a ceiling recorded only after a call returns stops the next call,
    // never the one that crosses it; admission decides before.
    #[test]
    fn a_call_is_refused_before_it_is_made_when_its_input_passes_what_is_left() {
        let mut budget = ceilings(1_000, 500, None);
        budget
            .record_usage(&Usage {
                input_tokens: 700,
                output_tokens: 100,
                ..Usage::default()
            })
            .unwrap();
        assert_eq!(budget.admit_call(300, 4_000, None).unwrap(), Some(400));
        let refused = budget.admit_call(301, 4_000, None).unwrap_err();
        assert_eq!(refused.bound, "input tokens");
        assert_eq!(refused.spent, 1_001);
    }

    #[test]
    fn a_calls_output_is_capped_to_what_is_left_of_the_output_ceiling() {
        let mut budget = ceilings(100_000, 1_000, None);
        assert_eq!(budget.admit_call(10, 4_000, None).unwrap(), Some(1_000));
        assert_eq!(budget.admit_call(10, 200, None).unwrap(), Some(200));
        budget
            .record_usage(&Usage {
                input_tokens: 10,
                output_tokens: 1_000,
                ..Usage::default()
            })
            .unwrap_err();
        let refused = budget.admit_call(10, 4_000, None).unwrap_err();
        assert_eq!(refused.bound, "output tokens");
    }

    // The input ceiling counts tokens read from the provider's cache and
    // written to it as it counts fresh ones, and a cache write costs a quarter
    // more on Anthropic's list, so pricing every input token at the fresh price
    // let a call the provider wrote to cache pass the ceiling.
    #[test]
    fn a_calls_input_is_priced_at_the_dearest_its_class_can_be() {
        let budget = ceilings(10_000_000, 10_000_000, Some(3_000_000));
        let fresh = priced(1_000_000, 2_000_000);
        let writes = oath_core::inference::Pricing {
            cached_input_micros_per_mtok: Some(100_000),
            cache_write_micros_per_mtok: Some(1_250_000),
            lasting_cache_write_micros_per_mtok: None,
            ..fresh.clone()
        };
        // A million in at a cache write's $1.25 leaves $1.75: 875,000 out.
        assert_eq!(
            budget
                .admit_call(1_000_000, 4_000_000, Some(&writes))
                .unwrap(),
            Some(875_000)
        );
        // At the fresh price alone it left two dollars.
        assert_eq!(
            budget
                .admit_call(1_000_000, 4_000_000, Some(&fresh))
                .unwrap(),
            Some(1_000_000)
        );
        // A cheaper cache read never lowers the bound below the fresh price.
        let reads = oath_core::inference::Pricing {
            cached_input_micros_per_mtok: Some(100_000),
            ..fresh.clone()
        };
        assert_eq!(
            budget
                .admit_call(1_000_000, 4_000_000, Some(&reads))
                .unwrap(),
            Some(1_000_000)
        );
        // Input that a cache write would price past what is left is refused.
        let refused = budget
            .admit_call(2_400_000, 4_000_000, Some(&writes))
            .unwrap_err();
        assert_eq!(refused.bound, "cost");
        assert_eq!(writes.dearest_input_micros_per_mtok(), 1_250_000);
        assert_eq!(reads.dearest_input_micros_per_mtok(), 1_000_000);
    }

    #[test]
    fn a_calls_output_is_held_to_what_is_left_of_its_cost_and_refused_when_none_is() {
        // Three dollars: a dollar per million tokens in, two out.
        let mut budget = ceilings(10_000_000, 10_000_000, Some(3_000_000));
        let pricing = priced(1_000_000, 2_000_000);
        // A million in costs a dollar, leaving two: a million out.
        assert_eq!(
            budget
                .admit_call(1_000_000, 4_000_000, Some(&pricing))
                .unwrap(),
            Some(1_000_000)
        );
        // The model's own limit, when lower, holds.
        assert_eq!(
            budget.admit_call(1_000_000, 500, Some(&pricing)).unwrap(),
            Some(500)
        );
        // One more token in leaves room for one fewer out, never a part.
        assert_eq!(
            budget
                .admit_call(1_000_001, 4_000_000, Some(&pricing))
                .unwrap(),
            Some(999_999)
        );
        // Input alone that uses what is left leaves nothing to answer with.
        let refused = budget
            .admit_call(3_000_000, 4_000_000, Some(&pricing))
            .unwrap_err();
        assert_eq!(refused.bound, "cost");
        // What was spent counts: two dollars gone leaves one.
        budget
            .record_usage(&Usage {
                cost_micros: Some(2_000_000),
                ..Usage::default()
            })
            .unwrap();
        assert_eq!(
            budget.admit_call(0, 4_000_000, Some(&pricing)).unwrap(),
            Some(500_000)
        );
        // Reasoning priced above output prices every output token.
        let reasoning = oath_core::inference::Pricing {
            reasoning_micros_per_mtok: Some(4_000_000),
            ..pricing
        };
        assert_eq!(
            budget.admit_call(0, 4_000_000, Some(&reasoning)).unwrap(),
            Some(250_000)
        );
        // Without a price, only the output ceiling holds it before the call;
        // the cost reported after it is held to the cost ceiling.
        assert_eq!(
            budget.admit_call(0, 4_000_000, None).unwrap(),
            Some(4_000_000)
        );
    }

    #[test]
    fn a_turn_without_ceilings_admits_every_call_uncapped() {
        let budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits::default(),
            ..TurnLimits::default()
        });
        assert_eq!(
            budget
                .admit_call(u64::MAX, u64::MAX, Some(&priced(u64::MAX, u64::MAX)))
                .unwrap(),
            None
        );
    }

    // A turn a person watches is not bounded by its calls, and is still stopped
    // when it repeats itself.
    #[test]
    fn a_watched_turn_has_no_call_limit_and_still_stops_when_it_makes_no_progress() {
        let limits = TurnLimits::default();
        assert_eq!(limits.resources.max_calls, None);
        assert_eq!(limits.max_tool_calls, None);
        assert_eq!(
            limits.max_no_progress_iterations,
            Some(NO_PROGRESS_ITERATIONS),
            "an unbounded loop is the failure a budget exists to prevent"
        );
        let mut budget = TurnBudget::new(limits);
        for _ in 0..1_000 {
            budget.charge_model_call().unwrap();
            budget.charge_tool_call().unwrap();
            budget.record_progress(true).unwrap();
        }
        for _ in 1..NO_PROGRESS_ITERATIONS {
            budget.record_progress(false).unwrap();
        }
        let stopped = budget.record_progress(false).unwrap_err();
        assert_eq!(stopped.bound, "iterations without progress");
        assert_eq!(
            limits.resources.max_cost_micros, None,
            "there is no price list to evaluate a cost ceiling against"
        );
    }

    #[test]
    fn a_stop_at_a_bound_a_person_sets_names_the_key_that_raises_it() {
        let mut budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits {
                max_calls: Some(1),
                ..ResourceLimits::default()
            },
            max_tool_calls: Some(1),
            max_no_progress_iterations: Some(1),
        });
        budget.charge_model_call().unwrap();
        budget.charge_tool_call().unwrap();
        for (stopped, key) in [
            (budget.charge_model_call().unwrap_err(), "max_model_calls"),
            (budget.charge_tool_call().unwrap_err(), "max_tool_calls"),
            (
                budget.record_progress(false).unwrap_err(),
                "max_iterations_without_progress",
            ),
        ] {
            assert_eq!(stopped.setting(), Some(key));
            let said = stopped.for_person();
            assert!(said.starts_with(&stopped.to_string()), "{said}");
            assert!(said.contains("send another prompt to go on"), "{said}");
            assert!(said.contains(&format!("`[turn] {key}`")), "{said}");
            assert!(
                crate::settings::TURN_KEYS.contains(&key),
                "{key} is a key [turn] reads"
            );
        }
        // A bound no `[turn]` key sets names none.
        let tokens = BudgetExhausted {
            bound: INPUT_TOKENS,
            limit: 1,
            spent: 1,
        };
        assert_eq!(tokens.setting(), None);
        assert_eq!(
            tokens.for_person(),
            "input tokens reached its limit of 1 at 1: send another prompt to go on"
        );
    }

    // A turn stopped at what it may cost says so in dollars, and which key raises it.
    #[test]
    fn a_turn_stopped_at_its_cost_says_so_in_dollars() {
        let stopped = BudgetExhausted {
            bound: COST,
            limit: 2_500_000,
            spent: 2_503_100,
        };
        assert_eq!(
            stopped.for_person(),
            "cost reached its limit of $2.50 at $2.51: send another prompt to go on, or raise \
             `[turn] max_cost` in your config.toml"
        );
    }

    // A root turn's wall-time limit holds its running time, what it ran before
    // and since this run began, refusing the next call once it is reached, in
    // seconds; a budget given no running time, a child's, is never stopped by
    // it here.
    #[test]
    fn a_root_turns_running_time_refuses_the_next_call_once_it_reaches_its_limit() {
        use oath_core::time::Timestamp;
        let minute = TurnLimits {
            resources: ResourceLimits {
                max_wall_time_ms: Some(60_000),
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        };
        let at =
            |seconds: i64| Timestamp::from_unix_nanos(i128::from(seconds) * 1_000_000_000).unwrap();
        let budget = TurnBudget::new(minute).with_running(30_000, at(100));
        assert!(budget.check_running(at(129)).is_ok(), "fifty-nine seconds");
        let stopped = budget.check_running(at(130)).unwrap_err();
        assert_eq!(stopped.bound, RUNNING_TIME);
        assert_eq!((stopped.limit, stopped.spent), (60, 60));
        assert_eq!(stopped.setting(), Some("max_running_minutes"));
        assert!(
            TurnBudget::new(minute).check_running(at(10_000)).is_ok(),
            "a child's is its timer's"
        );
    }

    // What is left of an allocation once a turn's spend and running time come
    // out of it, each dimension apart, a spent one at zero and an unset one
    // unset; the no-progress bound is the allocation's own.
    #[test]
    fn what_is_left_of_an_allocation_is_each_limit_less_what_was_spent() {
        let given = TurnLimits {
            resources: ResourceLimits {
                max_calls: Some(16),
                max_wall_time_ms: Some(60 * 60 * 1000),
                max_output_tokens: Some(1000),
                ..ResourceLimits::default()
            },
            max_tool_calls: Some(64),
            max_no_progress_iterations: Some(8),
        };
        let spent = TurnSpend {
            model_calls: 10,
            tool_calls: 70,
            output_tokens: 400,
            input_tokens: 9_999,
            ..TurnSpend::default()
        };
        let left = given.left_after(&spent, 25 * 60 * 1000);
        assert_eq!(left.resources.max_calls, Some(6));
        assert_eq!(left.max_tool_calls, Some(0), "spent past it, left at none");
        assert_eq!(left.resources.max_tool_calls, Some(0));
        assert_eq!(left.resources.max_wall_time_ms, Some(35 * 60 * 1000));
        assert_eq!(left.resources.max_output_tokens, Some(600));
        assert_eq!(left.resources.max_input_tokens, None, "unset stays unset");
        assert_eq!(left.max_no_progress_iterations, Some(8));
        // Nothing left of a dimension stops the next call at once.
        let mut nothing = TurnBudget::new(given.left_after(
            &TurnSpend {
                model_calls: 16,
                ..TurnSpend::default()
            },
            0,
        ));
        assert!(nothing.charge_model_call().is_err());
    }

    // An input-token ceiling counts every token sent, read from a cache and
    // written to it as well as fresh.
    #[test]
    fn an_input_ceiling_counts_what_a_cache_read_and_wrote() {
        let mut budget = TurnBudget::new(TurnLimits {
            resources: ResourceLimits {
                max_input_tokens: Some(100),
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        });
        let usage = oath_core::inference::Usage {
            input_tokens: 10,
            cached_input_tokens: Some(50),
            cache_write_tokens: Some(30),
            ..oath_core::inference::Usage::default()
        };
        budget.record_usage(&usage).unwrap();
        assert_eq!(budget.spend().input_tokens, 90, "fresh, read and written");
        assert!(budget.record_usage(&usage).is_err(), "180 is past 100");
    }

    // An unattended turn's stop names `[turn.unattended]`'s key, or `[turn]`'s
    // where the person's `[turn]` set the tighter value; says it ran
    // unattended, and, for a request that declared nothing, why; an interactive
    // turn's is as before.
    #[test]
    fn an_unattended_turns_stop_names_the_table_whose_bound_it_reached() {
        use oath_core::session::TurnIntent;
        let sixteen = BudgetExhausted {
            bound: MODEL_CALLS,
            limit: 16,
            spent: 16,
        };
        let watched = TurnLimits::default();
        let said = sixteen.for_person_as(TurnIntent::Unattended, &watched, true);
        assert!(said.starts_with(&sixteen.to_string()), "{said}");
        assert!(said.contains("this turn ran unattended"), "{said}");
        assert!(
            said.contains("`[turn.unattended] max_model_calls`"),
            "{said}"
        );
        assert!(!said.contains("request did not say"), "{said}");
        // A person's `[turn]` of ten bound it, not the table's sixteen.
        let ten = BudgetExhausted {
            limit: 10,
            spent: 10,
            ..sixteen
        };
        let watched_ten = TurnLimits {
            resources: ResourceLimits {
                max_calls: Some(10),
                ..ResourceLimits::default()
            },
            ..TurnLimits::default()
        };
        let said = ten.for_person_as(TurnIntent::Unattended, &watched_ten, true);
        assert!(said.contains("`[turn] max_model_calls`"), "{said}");
        // A request that said nothing is told why it ran unattended.
        let said = sixteen.for_person_as(TurnIntent::Unattended, &watched, false);
        assert!(
            said.contains("its request did not say a person watches it"),
            "{said}"
        );
        assert!(said.contains("restart it"), "{said}");
        // An interactive turn's stop is as it was.
        assert_eq!(
            sixteen.for_person_as(TurnIntent::Interactive, &watched, false),
            sixteen.for_person()
        );
        for key in crate::settings::TURN_UNATTENDED_KEYS {
            assert!(
                crate::settings::TURN_KEYS.contains(key),
                "{key} is a key of [turn] too, so the tighter can be named"
            );
        }
    }

    #[test]
    fn an_unattended_turn_is_bounded_on_every_axis_it_can_evaluate() {
        // Nobody can stop it, so the bounds have to actually bound something.
        let limits = TurnLimits::unattended();
        assert_eq!(limits.resources.max_calls, Some(16));
        assert_eq!(limits.max_tool_calls, Some(64));
        assert_eq!(
            limits.max_no_progress_iterations,
            Some(NO_PROGRESS_ITERATIONS)
        );
        assert_eq!(limits.resources.max_cost_micros, None);
    }
}
