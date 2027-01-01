//! What a live run may cost, and what it cost.
//!
//! Before a live experiment starts, the most it could spend is bounded from
//! the deployments' prices and the cases' budgets, and an experiment over
//! the person's ceiling is refused. A case whose budgets bound nothing, or a
//! deployment beyond this host's network with no price, cannot be bounded,
//! so a live experiment over it is refused rather than guessed at. While it
//! runs, what each trial spent is read back from its lab, and the experiment
//! stops once the ceiling is reached; a call that may have been billed more
//! than it reported is counted at the most it was admitted, and stops it only
//! where nothing bounded that.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::event::DomainEvent;
use oath_core::inference::{Billing, PolicyTag, ProviderKind};
use oath_inference::configuration::{self, Declarations};
use oath_store::{EventQuery, EventStore as _};
use oath_telemetry::eval::{EvalCase, Oracle};

use super::EvalError;
use super::source::ReadOnlyStore;

/// The most input a live judge is given in one call, in tokens.
///
/// **Provisional**: a judge is shown the task, the prompts and the last
/// answer (`JudgeRequest`), and sixteen thousand tokens holds a long answer
/// and its rubric while keeping one judgement's cost boundable.
pub const JUDGE_MAX_INPUT_TOKENS: u64 = 16_000;

/// The most output a live judge may give in one call, in tokens.
///
/// **Provisional**: its answer is one small JSON object (`JUDGE_POLICY`).
pub const JUDGE_MAX_OUTPUT_TOKENS: u64 = 1_024;

/// What a deployment costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Price {
    /// Nothing: it is scripted, or reached on this host's network with no
    /// price declared.
    Free,
    /// Per million tokens, in micro-units.
    PerMillion {
        /// Input: a declaration's dearest, of fresh, cached and
        /// cache-written tokens.
        input: u64,
        /// Output: a declaration's dearest, of output and reasoning.
        output: u64,
    },
}

impl Price {
    /// What `input` and `output` tokens cost, rounded up.
    fn of(self, input: u64, output: u64) -> u64 {
        match self {
            Self::Free => 0,
            Self::PerMillion {
                input: per_in,
                output: per_out,
            } => {
                let micros = u128::from(input) * u128::from(per_in)
                    + u128::from(output) * u128::from(per_out);
                u64::try_from(micros.div_ceil(1_000_000)).unwrap_or(u64::MAX)
            }
        }
    }

    /// The dearer of two, by what a million of each costs.
    fn max(self, other: Self) -> Self {
        let weight = |p: Self| match p {
            Self::Free => 0,
            Self::PerMillion { input, output } => u128::from(input) + u128::from(output),
        };
        match (self, other) {
            (
                Self::PerMillion {
                    input: a,
                    output: b,
                },
                Self::PerMillion {
                    input: c,
                    output: d,
                },
            ) => Self::PerMillion {
                input: a.max(c),
                output: b.max(d),
            },
            _ if weight(self) >= weight(other) => self,
            _ => other,
        }
    }
}

/// The prices of every deployment a configuration declares.
#[derive(Debug, Clone)]
pub(crate) struct Prices {
    /// Each by name: its price, or why it has none that bounds anything.
    by_name: BTreeMap<String, Result<Price, String>>,
}

impl Prices {
    /// The prices `declarations` give, the deployments in `plans` served on
    /// a ChatGPT plan and so costing nothing per token.
    pub(crate) fn of(
        declarations: &Declarations,
        plans: &std::collections::BTreeSet<String>,
    ) -> Self {
        let by_name = declarations
            .deployments
            .iter()
            .map(|d| {
                let price = match &d.pricing {
                    _ if plans.contains(&d.name) => Ok(Price::Free),
                    // Each token at the dearest its class can be: a
                    // turn's input ceiling counts fresh, cached and
                    // cache-written tokens alike, and its output ceiling
                    // reasoning with output.
                    Some(p) => Ok(Price::PerMillion {
                        input: p.dearest_input_micros_per_mtok(),
                        output: p.dearest_output_micros_per_mtok(),
                    }),
                    None if d.provider == ProviderKind::Scripted => Ok(Price::Free),
                    None => match configuration::location(d.provider, &d.endpoint, d.local_network)
                    {
                        Some(PolicyTag::Local | PolicyTag::Lan) => Ok(Price::Free),
                        _ => Err(format!(
                            "deployment {} declares no price and is reached beyond this \
                             host's network, so what it costs cannot be bounded; declare its \
                             pricing, zero for one that is free",
                            d.name
                        )),
                    },
                };
                (d.name.clone(), price)
            })
            .collect();
        Self { by_name }
    }

    /// `name`'s price.
    pub(crate) fn deployment(&self, name: &str) -> Result<Price, EvalError> {
        match self.by_name.get(name) {
            Some(Ok(price)) => Ok(*price),
            Some(Err(why)) => Err(EvalError::Case(why.clone())),
            None => Err(EvalError::Case(format!(
                "no models.toml declares deployment {name}"
            ))),
        }
    }

    /// The dearest any declared deployment could be, for a run the router
    /// routes as it chooses.
    pub(crate) fn dearest(&self) -> Result<Price, EvalError> {
        let mut out = Price::Free;
        for price in self.by_name.values() {
            out = out.max(price.clone().map_err(EvalError::Case)?);
        }
        Ok(out)
    }
}

/// The most one run of `case` can cost at `price`: each turn held to the
/// case's budgets, each of which the runtime enforces.
pub(crate) fn case_bound(case: &EvalCase, price: Price) -> Result<u64, EvalError> {
    let turns = 1 + u64::try_from(case.follow_ups.len()).unwrap_or(u64::MAX);
    if price == Price::Free {
        return Ok(0);
    }
    let b = &case.budgets;
    let by_tokens = match (b.max_input_tokens, b.max_output_tokens) {
        (Some(input), Some(output)) => Some(price.of(input, output)),
        _ => None,
    };
    let per_turn = match (b.max_cost_micros, by_tokens) {
        (Some(cost), Some(tokens)) => cost.min(tokens),
        (Some(cost), None) => cost,
        (None, Some(tokens)) => tokens,
        (None, None) => {
            return Err(EvalError::Case(format!(
                "case {}@{}'s budgets bound no cost: set max_cost_micros, or both \
                 max_input_tokens and max_output_tokens",
                case.id, case.version
            )));
        }
    };
    Ok(per_turn.saturating_mul(turns))
}

/// What `input` and `output` tokens cost at `price`, rounded up.
pub(crate) fn bound_tokens(price: Price, input: u64, output: u64) -> u64 {
    price.of(input, output)
}

/// The most judging one run of `case` can cost, at `per_call` a judgement.
pub(crate) fn judge_bound(case: &EvalCase, per_call: u64) -> u64 {
    let judged = case
        .oracles
        .iter()
        .filter(|o| matches!(o, Oracle::ModelJudge { .. }))
        .count();
    per_call.saturating_mul(u64::try_from(judged).unwrap_or(u64::MAX))
}

/// What the model calls recorded in a store cost, in micro-units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Spent {
    /// The most they can have cost: each call that reported its cost at that
    /// cost, and each that reported none at the most its turn admitted it to
    /// cost.
    pub(crate) at_most: u64,
    /// Whether every call reported its cost or was free, so that `at_most` is
    /// what they cost and not only a bound on it.
    pub(crate) told: bool,
    /// As `at_most`, each call served at less since nobody waited for it taken at the
    /// ordinary price.
    pub(crate) at_ordinary: u64,
}

/// What the model calls recorded in `store` cost, those of `session` alone
/// when it is named: `None` when a call may have cost more than it reported
/// and nothing bounds what it cost.
///
/// A call's completion says what is known of its billing. One billed as
/// reported, or never sent, cost what it reported, nothing where it reported
/// none. One that may have been billed more, its answer lost, is counted at
/// the most it was admitted, as its turn's budget charged it, and the spend is
/// then a bound and not told.
///
/// A completion written before billing was recorded says neither, and a call
/// of one that reported no cost is read as before: free where every route the
/// store took was one the bound counts free, and otherwise counted at the most
/// it can have cost, as far as the host's estimate of its input goes: a turn
/// admits a call on a priced deployment only where its cost, every token at its
/// dearest, fits in what the turn's cost limit has left after the turn's calls
/// before it, so that is what it is counted at, as a bound. A call whose turn
/// names no budget (a child's turn does not), whose budget has no cost limit,
/// or whose deployment has no price was admitted within no cost, and nothing
/// bounds the spend.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub(crate) fn spent(
    store: &ReadOnlyStore,
    session: Option<oath_core::ids::SessionId>,
) -> Result<Option<Spent>, EvalError> {
    let query = session.map_or_else(EventQuery::default, EventQuery::for_session);
    let events = store.events().read(&query)?;
    let reader = store.database().reader()?;
    // A call left uncosted is free only where every route the store took
    // was one the bound counts free: scripted, or on this host's network
    // with no price.
    let mut free_only = true;
    // The routes taken on a priced deployment, each call's route, and each
    // turn's budget, for bounding a call left uncosted.
    let mut priced_routes = BTreeSet::new();
    // The routes taken that the bound counts free, for a lost call on one.
    let mut free_routes = BTreeSet::new();
    let mut route_of = BTreeMap::new();
    let mut budget_of = BTreeMap::new();
    // What each call was admitted, where its start says.
    let mut admitted_of = BTreeMap::new();
    for envelope in &events {
        match &envelope.payload {
            DomainEvent::RouteSelected(selected) => {
                let deployment = oath_store::repository::catalog::get_deployment(
                    &reader,
                    selected.selected_deployment_id,
                )?;
                let free = deployment.as_ref().is_some_and(|d| {
                    d.pricing.is_none()
                        && (d.provider == ProviderKind::Scripted
                            || d.policy_tags
                                .iter()
                                .any(|t| matches!(t, PolicyTag::Local | PolicyTag::Lan)))
                });
                free_only &= free;
                if free {
                    free_routes.insert(selected.route_decision_id);
                }
                if deployment.is_some_and(|d| d.pricing.is_some()) {
                    priced_routes.insert(selected.route_decision_id);
                }
            }
            DomainEvent::InferenceInvocationStarted(started) => {
                route_of.insert(started.invocation_id, started.route_decision_id);
                if let Some(admitted) = started.admitted {
                    admitted_of.insert(started.invocation_id, admitted);
                }
            }
            DomainEvent::TurnStarted(started) => {
                if let Some(budget) = started.budget_id {
                    budget_of.insert(started.turn_id, budget);
                }
            }
            _ => {}
        }
    }
    let mut total = 0u64;
    let mut saved = 0u64;
    let mut told = true;
    // What each turn's calls cost, as its budget counted them when it
    // admitted the next: a call left uncosted, written before billing was
    // recorded, adds nothing there either.
    let mut turn_spent: BTreeMap<oath_core::ids::TurnId, u64> = BTreeMap::new();
    for envelope in &events {
        let DomainEvent::InferenceInvocationCompleted(completed) = &envelope.payload else {
            continue;
        };
        // As its completion says it was billed, where it says.
        let recorded = match completed.billing {
            Some(Billing::Reported | Billing::NotSent) => {
                Some((completed.usage.cost_micros.unwrap_or(0), true))
            }
            // At its bound; or nothing, told, on a route the bound counts
            // free, which has no price to bound it by.
            Some(Billing::AtMost) => oath_core::inference::charged(
                &completed.usage,
                completed.billing,
                admitted_of.get(&completed.invocation_id),
            )
            .cost_micros
            .map(|bound| (bound, false))
            .or_else(|| {
                route_of
                    .get(&completed.invocation_id)
                    .is_some_and(|route| free_routes.contains(route))
                    .then_some((0, true))
            }),
            None => None,
        };
        let cost = match (recorded, completed.usage.cost_micros) {
            (Some((cost, as_told)), _) => {
                told &= as_told;
                cost
            }
            (None, Some(cost)) => cost,
            (None, None) if free_only => 0,
            (None, None) => {
                let priced = route_of
                    .get(&completed.invocation_id)
                    .is_some_and(|route| priced_routes.contains(route));
                let limit = match envelope.turn_id.and_then(|turn| budget_of.get(&turn)) {
                    Some(budget) => oath_store::repository::budget::get(&reader, *budget)?
                        .and_then(|b| b.limits.max_cost_micros),
                    None => None,
                };
                match (priced, limit, envelope.turn_id) {
                    (true, Some(limit), Some(turn)) => {
                        let before = turn_spent.get(&turn).copied().unwrap_or(0);
                        total = total.saturating_add(limit.saturating_sub(before));
                        told = false;
                        continue;
                    }
                    _ => return Ok(None),
                }
            }
        };
        total = total.saturating_add(cost);
        if let (Some(paid), Some(ordinary)) = (
            completed.usage.cost_micros,
            completed.usage.cost_at_ordinary(),
        ) {
            saved = saved.saturating_add(ordinary.saturating_sub(paid));
        }
        if let Some(turn) = envelope.turn_id {
            let spent = turn_spent.entry(turn).or_insert(0);
            *spent = spent.saturating_add(cost);
        }
    }
    Ok(Some(Spent {
        at_most: total,
        told,
        at_ordinary: total.saturating_add(saved),
    }))
}

/// The most the model calls recorded in `store` can have cost, those of
/// `session` alone when it is named, for keeping a ceiling: `None` when
/// nothing bounds it ([`spent`]).
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub(crate) fn spent_at_most(
    store: &ReadOnlyStore,
    session: Option<oath_core::ids::SessionId>,
) -> Result<Option<u64>, EvalError> {
    Ok(spent(store, session)?.map(|s| s.at_most))
}

/// What the model calls recorded in `store` would cost at the ordinary price,
/// those of `session` alone when it is named, for measuring a run by, as
/// [`cost_told`] has it.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub(crate) fn cost_compared(
    store: &ReadOnlyStore,
    session: Option<oath_core::ids::SessionId>,
) -> Result<Option<u64>, EvalError> {
    Ok(spent(store, session)?
        .filter(|s| s.told)
        .map(|s| s.at_ordinary))
}

/// What the model calls recorded in `store` cost, those of `session` alone
/// when it is named, for measuring a run by: `None` when a call reported no
/// cost and was not free, though a bound on it may be known ([`spent`]), so
/// that a run whose cost is only bounded is never measured by its bound.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub(crate) fn cost_told(
    store: &ReadOnlyStore,
    session: Option<oath_core::ids::SessionId>,
) -> Result<Option<u64>, EvalError> {
    Ok(spent(store, session)?.filter(|s| s.told).map(|s| s.at_most))
}

/// Whether `case`'s requirements hold of `deployment` as `declarations`
/// declare it: a capability declared absent, or a window too small, refuses
/// the experiment before anything runs.
pub(crate) fn requirements_met(
    case: &EvalCase,
    declarations: &oath_inference::configuration::Declarations,
    deployment: &str,
) -> Result<(), EvalError> {
    let requires = &case.requires;
    if requires.of_deployment_is_empty() {
        return Ok(());
    }
    let declared = declarations
        .deployments
        .iter()
        .find(|d| d.name == deployment)
        .ok_or_else(|| {
            EvalError::Case(format!("no models.toml declares deployment {deployment}"))
        })?;
    let model = declarations.model(&declared.model).ok_or_else(|| {
        EvalError::Case(format!("deployment {deployment}'s model is not declared"))
    })?;
    let says = |deployment: Option<bool>, model: Option<bool>| deployment.or(model);
    let lacks = |what: &str| {
        Err(EvalError::Case(format!(
            "case {}@{} requires {what}, which deployment {deployment} does not declare",
            case.id, case.version
        )))
    };
    if requires.tools && says(declared.capabilities.tools, model.capabilities.tools) != Some(true) {
        return lacks("tools");
    }
    if requires.structured_output
        && says(
            declared.capabilities.structured_output,
            model.capabilities.structured_output,
        ) != Some(true)
    {
        return lacks("structured output");
    }
    let window = declared.context_limit.unwrap_or(model.context_limit);
    if requires.min_context_tokens.is_some_and(|min| window < min) {
        return lacks("a larger window");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A case's input budget counts fresh, cached and cache-written tokens
    // alike, so its bound prices each at the dearest of the three, and its
    // output at the dearer of output and reasoning.
    #[test]
    fn a_declared_price_bounds_each_token_at_the_dearest_its_class_can_be() {
        use oath_inference::configuration::DeclaredPricing;
        let declared = |cached, write, reasoning| DeclaredPricing {
            effective_from: None,
            input_micros_per_mtok: 2_000_000,
            output_micros_per_mtok: 10_000_000,
            cached_input_micros_per_mtok: cached,
            cache_write_micros_per_mtok: write,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: reasoning,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        };
        let list = declared(Some(100_000), Some(2_500_000), None);
        assert_eq!(list.dearest_input_micros_per_mtok(), 2_500_000);
        assert_eq!(list.dearest_output_micros_per_mtok(), 10_000_000);
        let plain = declared(None, None, None);
        assert_eq!(plain.dearest_input_micros_per_mtok(), 2_000_000);
        let reasoning = declared(None, None, Some(12_000_000));
        assert_eq!(reasoning.dearest_output_micros_per_mtok(), 12_000_000);
        // A turn of 64,000 in and 8,000 out at Sonnet 5.5's list: $0.24,
        // where pricing input fresh said $0.208.
        let price = Price::PerMillion {
            input: list.dearest_input_micros_per_mtok(),
            output: list.dearest_output_micros_per_mtok(),
        };
        assert_eq!(price.of(64_000, 8_000), 240_000);
    }

    #[test]
    fn a_price_rounds_up_and_the_dearer_of_two_takes_each_side() {
        let p = Price::PerMillion {
            input: 3_000_000,
            output: 15_000_000,
        };
        assert_eq!(p.of(1, 0), 3);
        assert_eq!(
            Price::PerMillion {
                input: 1,
                output: 0
            }
            .of(1, 0),
            1
        );
        assert_eq!(Price::Free.of(1_000_000, 1_000_000), 0);
        assert_eq!(
            p.max(Price::PerMillion {
                input: 4_000_000,
                output: 1
            }),
            Price::PerMillion {
                input: 4_000_000,
                output: 15_000_000
            }
        );
        assert_eq!(Price::Free.max(p), p);
    }
}
