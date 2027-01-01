//! What a turn used, carried on its `turn.completed`.
//!
//! Summed from the turn's invocations as the store holds them, each
//! reached through its context manifest, so a turn that waited and went on
//! sums the invocations of every run of its loop, and a turn recovery or a
//! cancel ended sums what it made before. An invocation that contributed
//! nothing, zero tokens and no answer, is counted among the turn's
//! invocations and adds nothing to its tokens or its price
//! ([`oath_core::inference::Usage::contributed`]).
//!
//! **Whether it has a price** is [`Priced::of`] each contributing
//! invocation, joined by [`Priced::and`]: one with no price leaves the turn
//! with none, never a partial sum shown as its cost; calls on a plan and
//! priced calls together cost the priced ones' sum; only calls all on a
//! plan are the plan's. A turn none of whose invocations contributed has
//! no price it can name, so it is `UNPRICED`, its cost absent, never a
//! cost of zero: a choice, the reading that claims nothing.
//!
//! **The context's fill** is the last contributing invocation's input
//! against its manifest's window, its input being everything it sent: the
//! input tokens, those served from the provider's cache and those written
//! to it, since each held a place in the window: a provider counts its
//! cached input apart from the rest, and the window holds both.

use oath_core::ids::TurnId;
use oath_core::session::{ContextFill, Priced, TurnUsage};

/// What the turn `turn_id` used, read from `db`.
///
/// # Errors
///
/// The store's, when the turn's invocations cannot be read.
pub fn of_turn(db: &oath_store::Database, turn_id: TurnId) -> oath_store::StoreResult<TurnUsage> {
    let reader = db.reader()?;
    let invocations =
        oath_store::repository::inference::list_invocations_for_turn(&reader, turn_id)?;
    Ok(summed(invocations.iter().map(|(invocation, limit)| {
        (invocation.usage, invocation.finish_reason, *limit)
    })))
}

/// The window the call `invocation_id` was compiled for, by its manifest; `None` where it has none.
///
/// # Errors
///
/// The store's.
pub fn window_of(
    db: &oath_store::Database,
    invocation_id: oath_core::ids::InvocationId,
) -> oath_store::StoreResult<Option<u64>> {
    oath_store::repository::inference::window_of(&db.reader()?, invocation_id)
}

/// What the call `invocation_id` was served by: its model, by its configured name, and how hard that was asked to
/// think; `None` for one that is not stored.
///
/// # Errors
///
/// The store's.
pub fn served_by(
    db: &oath_store::Database,
    invocation_id: oath_core::ids::InvocationId,
) -> oath_store::StoreResult<Option<(String, oath_core::inference::ReasoningIntensity)>> {
    oath_store::repository::inference::served_by(&db.reader()?, invocation_id)
}

/// What the turn `turn_id` used, read from `db`, or `None`, logged, where
/// it cannot be read: a turn's end is never lost to how much it used.
#[must_use]
pub fn of_turn_in(db: &oath_store::Database, turn_id: TurnId) -> Option<TurnUsage> {
    match of_turn(db, turn_id) {
        Ok(usage) => Some(usage),
        Err(error) => {
            tracing::warn!(%turn_id, %error, "a turn's usage could not be read; its end is recorded without it");
            None
        }
    }
}

/// The usage of a turn whose invocations used `each`: its usage, why it
/// stopped, and its manifest's window, oldest first.
#[must_use]
pub fn summed(
    each: impl IntoIterator<
        Item = (
            oath_core::inference::Usage,
            Option<oath_core::inference::FinishReason>,
            u64,
        ),
    >,
) -> TurnUsage {
    let mut usage = TurnUsage {
        input_tokens: 0,
        output_tokens: 0,
        reasoning_tokens: None,
        thinking_tokens: None,
        cached_input_tokens: None,
        cache_write_tokens: None,
        cost_micros: None,
        priced: Priced::Unpriced,
        invocations: 0,
        context: None,
    };
    let mut priced: Option<Priced> = None;
    let mut cost: u64 = 0;
    let add = |sum: &mut Option<u64>, one: Option<u64>| {
        if let Some(one) = one {
            *sum = Some(sum.unwrap_or(0).saturating_add(one));
        }
    };
    for (one, finish, limit) in each {
        usage.invocations += 1;
        if !one.contributed(finish) {
            continue;
        }
        usage.input_tokens = usage.input_tokens.saturating_add(one.input_tokens);
        usage.output_tokens = usage.output_tokens.saturating_add(one.output_tokens);
        add(&mut usage.reasoning_tokens, one.reasoning_tokens);
        add(&mut usage.thinking_tokens, one.thinking_tokens);
        add(&mut usage.cached_input_tokens, one.cached_input_tokens);
        add(&mut usage.cache_write_tokens, one.cache_write_tokens);
        cost = cost.saturating_add(one.cost_micros.unwrap_or(0));
        let this = Priced::of(&one);
        priced = Some(priced.map_or(this, |so_far| so_far.and(this)));
        usage.context = (limit > 0).then(|| ContextFill {
            input_tokens: one
                .input_tokens
                .saturating_add(one.cached_input_tokens.unwrap_or(0))
                .saturating_add(one.cache_write_tokens.unwrap_or(0)),
            context_limit: limit,
        });
    }
    usage.priced = priced.unwrap_or(Priced::Unpriced);
    usage.cost_micros = (usage.priced == Priced::Priced).then_some(cost);
    usage
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::inference::{CostSource, FinishReason, Usage};

    fn used(input: u64, output: u64, cost: Option<u64>, source: Option<CostSource>) -> Usage {
        Usage {
            input_tokens: input,
            output_tokens: output,
            reasoning_tokens: None,
            thinking_tokens: None,
            cached_input_tokens: None,
            cache_write_tokens: None,
            lasting_cache_write_tokens: None,
            sound_millis: None,
            price_percent: None,
            cost_micros: cost,
            cost_source: source,
            provider_reported: true,
            searches: None,
        }
    }

    fn priced(input: u64, cost: u64) -> Usage {
        used(input, 10, Some(cost), Some(CostSource::Price))
    }

    fn plan(input: u64) -> Usage {
        used(input, 10, Some(0), Some(CostSource::Plan))
    }

    fn unpriced(input: u64) -> Usage {
        used(input, 10, None, None)
    }

    // An unpriced deployment's turn is "not priced", never zero; a plan's is
    // the plan's; a turn's cost is present exactly when it is priced.
    #[test]
    fn an_unpriced_call_leaves_the_turn_unpriced_and_never_a_cost_of_zero() {
        let stop = Some(FinishReason::Stop);
        let alone = summed([(unpriced(100), stop, 1000)]);
        assert_eq!(alone.priced, Priced::Unpriced);
        assert_eq!(alone.cost_micros, None, "no cost, not a cost of zero");
        assert!(alone.validate().is_ok());

        let mixed = summed([(priced(100, 7), stop, 1000), (unpriced(50), stop, 1000)]);
        assert_eq!(mixed.priced, Priced::Unpriced, "a sum missing a part");
        assert_eq!(mixed.cost_micros, None);
        assert_eq!(mixed.input_tokens, 150);

        let on_plan = summed([(plan(100), stop, 1000), (plan(20), stop, 1000)]);
        assert_eq!(on_plan.priced, Priced::Plan);
        assert_eq!(on_plan.cost_micros, None, "a plan's turn carries no cost");
        assert!(on_plan.validate().is_ok());

        let plan_and_priced = summed([(plan(100), stop, 1000), (priced(20, 9), stop, 1000)]);
        assert_eq!(plan_and_priced.priced, Priced::Priced);
        assert_eq!(plan_and_priced.cost_micros, Some(9));

        let all_priced = summed([(priced(100, 7), stop, 1000), (priced(20, 9), stop, 1000)]);
        assert_eq!(all_priced.priced, Priced::Priced);
        assert_eq!(all_priced.cost_micros, Some(16));
        assert_eq!(all_priced.invocations, 2);
        assert!(all_priced.validate().is_ok());
    }

    // A turn that used nothing names no price.
    #[test]
    fn a_turn_whose_calls_got_no_answer_counts_them_and_names_no_price() {
        let refused = summed([
            (Usage::default(), Some(FinishReason::Error), 1000),
            (Usage::default(), Some(FinishReason::Cancelled), 1000),
            (Usage::default(), None, 1000),
            (Usage::default(), Some(FinishReason::Unknown), 1000),
        ]);
        assert_eq!(refused.invocations, 4);
        assert_eq!((refused.input_tokens, refused.output_tokens), (0, 0));
        assert_eq!(refused.priced, Priced::Unpriced);
        assert_eq!(refused.cost_micros, None);
        assert_eq!(refused.context, None, "no call filled the window");

        // A failed attempt that got no answer does not spoil the price of
        // the fallback that answered.
        let fell_back = summed([
            (Usage::default(), Some(FinishReason::Error), 1000),
            (priced(40, 3), Some(FinishReason::Stop), 2000),
        ]);
        assert_eq!(fell_back.priced, Priced::Priced);
        assert_eq!(fell_back.cost_micros, Some(3));
        assert_eq!(fell_back.invocations, 2);

        let none = summed([]);
        assert_eq!((none.invocations, none.priced), (0, Priced::Unpriced));
    }

    // The context's fill is the last call's input against its route's window,
    // cached input included.
    #[test]
    fn the_fill_is_the_last_answered_calls_whole_input_against_its_window() {
        let mut cached = priced(100, 1);
        cached.cached_input_tokens = Some(900);
        cached.cache_write_tokens = Some(24);
        let usage = summed([
            (priced(10, 1), Some(FinishReason::ToolCall), 4000),
            (cached, Some(FinishReason::Stop), 8000),
            (Usage::default(), Some(FinishReason::Error), 16_000),
        ]);
        assert_eq!(
            usage.context,
            Some(ContextFill {
                input_tokens: 1024,
                context_limit: 8000
            })
        );
        assert_eq!(usage.cached_input_tokens, Some(900));
        assert_eq!(usage.cache_write_tokens, Some(24));
        assert_eq!(usage.reasoning_tokens, None, "none reported is not zero");
        // A manifest naming no window gives no fill, and the usage holds.
        let windowless = summed([(priced(10, 1), Some(FinishReason::Stop), 0)]);
        assert_eq!(windowless.context, None);
        assert!(windowless.validate().is_ok());
    }
}
