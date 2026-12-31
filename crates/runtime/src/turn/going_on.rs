//! An answer that did not come whole, gone on with.
//!
//! An answer its provider cut off at the output limit, and can go on with, is
//! gone on with where it stopped, inside a call's arguments too: the same
//! request, in a call of its own, which its provider charges and the turn's
//! limits admit as any other. Its answer is the whole of both, and is what the
//! turn then takes. Where the provider cannot, or the turn's limits admit no
//! more, or it will not after all, what there is of the answer is cut off, and
//! is met as one is: never taken for whole, its text kept and marked, none of
//! its calls run, and the model asked to go on.
//!
//! So is what had arrived of an answer whose call failed part way, where there
//! is enough of it that writing it again would cost more than being asked to go
//! on does; and what an answer that filled its model's window had written.

use std::sync::Arc;

use oath_core::event::CutBy;
use oath_core::ids::{ContextManifestId, DeploymentId, InvocationId, TurnId};
use oath_core::inference::{
    AdmittedSpend, Billing, Pricing, RetryReason, RouteDecision, first_attempt,
};
use oath_inference::chain::{Chain, FailedRoute, Next};
use oath_inference::contract::{
    Arrived, InferenceOutputItem, InferenceRequest, InferenceResult, ProviderAdapter, ToolCall,
    Unfinished,
};
use oath_inference::health::Observed;
use oath_inference::routing::Returning;
use oath_inference::{ErrorClass, ProviderError};

use super::calling::{Calling, Starting};
use super::{
    InvocationCompletion, SessionHandle, StopReason, TurnProgress, TurnRunner, carried_counts,
    refusal_result, waiting,
};
use crate::budget::{BudgetExhausted, TurnBudget};
use crate::error::RuntimeResult;
use crate::situation;

/// The least text, in bytes, of an answer whose call failed part way that is
/// kept and gone on from. A shorter one is written again: what is begun afresh
/// reads better than what is joined, and it costs little.
///
/// **Provisional**: some 500 tokens.
const WORTH_KEEPING: usize = 2_000;

/// The most calls of an answer cut off its model is shown, and the most of each
/// one's arguments, in characters.
///
/// **Provisional**: enough to ask for them again.
const CALLS_SHOWN: usize = 8;
const ARGUMENTS_SHOWN: usize = 600;

/// The host's words to a model whose last answer's call failed part way.
pub const LOST_OBSERVATION: &str = "The call that was writing your last answer failed part way. \
     What had arrived of its text was kept and marked; none of its tool calls ran. Go on from \
     where it stops, without repeating it.";

/// The host's words to a model whose last answer filled its window.
pub const WINDOW_OBSERVATION: &str = "Your last answer filled your context window and was cut off \
     there. Its text was kept and marked; none of its tool calls ran. What you are shown is \
     shortened to make room. Go on from where the text stops, without repeating it.";

/// An answer its provider cut off, its call still open, and what that call was.
pub(super) struct CutAnswer<'c> {
    pub(super) route: &'c RouteDecision,
    /// How fast its session asked for it to be served.
    pub(super) speed: Option<oath_core::inference::Speed>,
    pub(super) context_manifest_id: ContextManifestId,
    pub(super) adapter: &'c Arc<dyn ProviderAdapter>,
    pub(super) request: InferenceRequest,
    pub(super) invocation_id: InvocationId,
    pub(super) result: InferenceResult,
    /// Whether the turn ends on this answer whatever it spends.
    pub(super) last: bool,
}

/// How going on with an answer ended.
pub(super) enum WentOn {
    /// The answer, whole or as far as it got, the last call that wrote any of it,
    /// ended and charged for, and the limit of the turn's that a whole one crossed.
    Answered(InvocationId, Box<InferenceResult>, Option<BudgetExhausted>),
    /// The turn was cancelled.
    Cancelled,
}

/// How one more part of an answer was asked for.
enum More {
    Answered(InvocationId, Box<InferenceResult>),
    /// It was not to be had, and what had arrived of it.
    GivenUp(Option<Arrived>),
    Cancelled,
}

/// What a call that goes on with an answer was admitted to.
struct Admission {
    /// The tokens it sends.
    input: u64,
    /// The most it may write.
    most: u64,
    spend: AdmittedSpend,
}

impl TurnRunner<'_> {
    /// What `deployment_id` charges now, for a call its session asked for at `speed`: what
    /// it last charged, or the most it may where that is more.
    pub(super) fn charged_now(
        &self,
        deployment_id: DeploymentId,
        speed: Option<oath_core::inference::Speed>,
    ) -> Option<Pricing> {
        self.router.registry().get(deployment_id).and_then(|entry| {
            let last = self.router.health().charges(deployment_id);
            let most = last.max(entry.adapter.costs_at_most(speed));
            Some(entry.deployment.pricing.as_ref()?.charged_at(most))
        })
    }

    /// Count what this turn's children hold of it against `budget`: a child's
    /// allocation while it runs, its spend once it ended.
    pub(super) fn count_children(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        budget: &mut TurnBudget,
    ) -> Result<(), StopReason> {
        if let Some(host) = self.catalog.agent_host() {
            budget.set_delegated(
                host.children_charge(handle.agent_id, turn_id)
                    .map_err(StopReason::Host)?,
            );
        }
        Ok(())
    }

    /// End the call `invocation_id`, which failed with `error`, and charge the
    /// turn for it: what its provider billed, and, where that may be more than
    /// it reported, its answer lost, the most it was `admitted`. The inner
    /// result says whether the turn's limits still stand.
    pub(super) fn end_failed(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        (invocation_id, admitted): (InvocationId, &AdmittedSpend),
        error: &ProviderError,
    ) -> RuntimeResult<Result<(), BudgetExhausted>> {
        let spent = error.usage.as_deref().copied();
        let billing = Billing::from(error.billed);
        self.close_invocation(
            handle,
            turn_id,
            progress,
            invocation_id,
            InvocationCompletion::failed_after(spent, RetryReason::from(error.class), billing),
        )?;
        if spent.is_none() && billing != Billing::AtMost {
            return Ok(Ok(()));
        }
        Ok(budget.record_usage(&oath_core::inference::charged(
            &spent.unwrap_or_default(),
            Some(billing),
            Some(admitted),
        )))
    }

    /// Go on with `cut` until it is whole, or no more of it is to be had.
    pub(super) async fn go_on(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        cut: CutAnswer<'_>,
    ) -> Result<WentOn, StopReason> {
        let (mut invocation_id, mut result) = (cut.invocation_id, cut.result.clone());
        loop {
            let within = budget.record_usage(&result.usage);
            let whole = !crate::action::cut_off(result.finish_reason);
            // What it goes on from is sent again as input, and what it had
            // written with it.
            let input = result
                .usage
                .sent_input_tokens()
                .saturating_add(result.usage.output_tokens);
            let more = match result.unfinished.take() {
                Some(unfinished) if !whole && within.is_ok() => self
                    .admit_more(handle, turn_id, budget, &cut, input)?
                    .map(|admission| (unfinished, admission)),
                _ => None,
            };
            self.close_invocation(
                handle,
                turn_id,
                progress,
                invocation_id,
                InvocationCompletion::completed(result.usage, result.finish_reason)
                    .carrying(carried_counts(&result))
                    .going_on(more.is_some()),
            )?;
            let Some((unfinished, admission)) = more else {
                // One cut off is recorded before the limit it crossed stops
                // the turn, at its next call.
                let crossed = within.err().filter(|_| whole && !cut.last);
                return Ok(WentOn::Answered(invocation_id, Box::new(result), crossed));
            };
            let from = invocation_id;
            match self
                .more(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    &cut,
                    (from, unfinished),
                    admission,
                )
                .await?
            {
                More::Answered(id, answered) => (invocation_id, result) = (id, *answered),
                More::GivenUp(arrived) => {
                    if let Some(arrived) = arrived.filter(|a| a.text.len() > result.text().len()) {
                        result.items = std::iter::once(InferenceOutputItem::AssistantText {
                            text: arrived.text,
                        })
                        .chain(arrived.calls.into_iter().map(InferenceOutputItem::ToolCall))
                        .collect();
                    }
                    return Ok(WentOn::Answered(invocation_id, Box::new(result), None));
                }
                More::Cancelled => return Ok(WentOn::Cancelled),
            }
        }
    }

    /// Admit a call that goes on with `cut`, sending `input` tokens, where the
    /// turn's limits do and nothing holds it: a call the turn would start at
    /// the head of its loop, held to what one is there.
    fn admit_more(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        budget: &mut TurnBudget,
        cut: &CutAnswer<'_>,
        input: u64,
    ) -> Result<Option<Admission>, StopReason> {
        if self.cancellation.is_cancelled()
            || self
                .disk_floor
                .check(self.writer.database().path())
                .is_err()
            || self.session_paused(handle)?
        {
            return Ok(None);
        }
        self.count_children(handle, turn_id, budget)?;
        let limit = cut.adapter.constraints().output_limit;
        let pricing = self.charged_now(cut.route.selected_deployment_id, cut.speed);
        if budget.check_running(self.clock.now()).is_err() {
            return Ok(None);
        }
        let Ok(most) = budget.admit_call(input, limit, pricing.as_ref()) else {
            return Ok(None);
        };
        if budget.charge_model_call().is_err() {
            return Ok(None);
        }
        let most = most.map_or(limit, |most| most.min(limit));
        Ok(Some(Admission {
            input,
            most,
            spend: AdmittedSpend::at(input, most, pricing.as_ref()),
        }))
    }

    /// The rest of `cut` from `unfinished`, what the call `from` left of it, or
    /// as much more as one answer holds. A call that fails for what passes by
    /// itself is made again with the same, as it is good for longer than a turn
    /// waits; any other failure is its provider's last word on it.
    #[expect(
        clippy::too_many_arguments,
        reason = "a turn's every step is told whose turn it is and where it stands"
    )]
    async fn more(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        cut: &CutAnswer<'_>,
        (from, unfinished): (InvocationId, Unfinished),
        mut admission: Admission,
    ) -> Result<More, StopReason> {
        let deployment_id = cut.route.selected_deployment_id;
        let mut chain = Chain::new();
        let mut waited = waiting::Waited::default();
        let mut retry: Option<(InvocationId, RetryReason)> = None;
        let mut attempt_index = first_attempt();
        loop {
            self.pass_gate().await;
            let Some(place) = self
                .pace(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    deployment_id,
                    admission.input,
                )
                .await?
            else {
                self.router.health().release_trial(deployment_id);
                return Ok(More::Cancelled);
            };
            let invocation_id: InvocationId = self.writer.ids().next();
            self.start_invocation(
                handle,
                turn_id,
                progress,
                &Starting {
                    invocation_id,
                    route_decision_id: cut.route.id,
                    context_manifest_id: cut.context_manifest_id,
                    attempt_index,
                    retry: retry.take(),
                    continues: Some(from),
                    admitted: admission.spend,
                },
            )?;
            let mut request = cut.request.clone().going_on_with(unfinished.clone());
            request.invocation_id = invocation_id;
            request.max_output_tokens = Some(admission.most);
            let calling = Calling {
                deployment_id,
                adapter: cut.adapter,
                request,
                place,
                refused: None,
                estimated_input: admission.input,
                admitted: admission.spend,
            };
            let Some((answered, latency)) = self
                .called(handle, turn_id, progress, budget, calling)
                .await?
            else {
                // Its person's words ended it: there is no more of it, and what
                // there is goes on from them.
                return Ok(match progress.spoken_over.take() {
                    Some(_) => More::GivenUp(None),
                    None => More::Cancelled,
                });
            };
            let mut error = match answered {
                Ok(result) => {
                    self.observe(deployment_id, Observed::Answered { latency }, progress)?;
                    progress.cached = Some((deployment_id, now_cached(&result)));
                    return Ok(More::Answered(invocation_id, Box::new(result)));
                }
                Err(error) if error.class.is_refusal() => {
                    self.router.health().release_trial(deployment_id);
                    let refused = refusal_result(invocation_id, error);
                    return Ok(More::Answered(invocation_id, Box::new(refused)));
                }
                Err(error) => error,
            };
            self.observe(deployment_id, Observed::failed(&error), progress)?;
            let within = self.end_failed(
                handle,
                turn_id,
                progress,
                budget,
                (invocation_id, &admission.spend),
                &error,
            )?;
            let given_up = More::GivenUp(error.arrived().cloned());
            if within.is_err() {
                return Ok(given_up);
            }
            let passing = self.held_out(deployment_id, &mut error);
            let failed = FailedRoute {
                deployment_id,
                model_id: cut.route.selected_model_id,
                provider: cut.adapter.provider_kind(),
            };
            let returning = passing.map(|passing| Returning {
                deployment_id,
                class: passing.class,
                at: passing.at,
                said: passing.said,
            });
            let seen_through = match (
                chain.after_error(failed, &error, self.retry_timing),
                &returning,
            ) {
                (Next::Retry { wait }, _) => {
                    self.wait_to_retry(
                        handle,
                        turn_id,
                        progress,
                        deployment_id,
                        invocation_id,
                        wait,
                        passing,
                    )
                    .await?
                }
                (_, Some(returning)) => match self.may_wait(returning, budget, &waited) {
                    Ok(wait) => {
                        chain = Chain::new();
                        self.wait_for_limit(handle, turn_id, progress, wait, returning, &mut waited)
                            .await?
                    }
                    Err(_) => return Ok(given_up),
                },
                _ => return Ok(given_up),
            };
            if !seen_through {
                return Ok(More::Cancelled);
            }
            let Some(again) = self.admit_more(handle, turn_id, budget, cut, admission.input)?
            else {
                return Ok(given_up);
            };
            admission = again;
            retry = Some((invocation_id, RetryReason::from(error.class)));
            attempt_index += 1;
        }
    }

    /// Keep what had arrived of an answer whose call failed with `error`, where
    /// it is worth going on from: its text as its message, marked, and the
    /// host's word to the model to go on from it. A value of a schema is never
    /// joined from two answers.
    pub(super) fn keep_arrived(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        error: &ProviderError,
    ) -> Result<(), StopReason> {
        let Some(arrived) = error.arrived().filter(|arrived| {
            !arrived.text.trim().is_empty() && progress.output_contract.is_none()
        }) else {
            return Ok(());
        };
        let (by, source, said) = if error.class == ErrorClass::ContextOverflow {
            (
                CutBy::ContextWindow,
                "host.answer_filled_window",
                WINDOW_OBSERVATION,
            )
        } else if arrived.text.len() >= WORTH_KEEPING {
            (CutBy::CallFailed, "host.answer_lost", LOST_OBSERVATION)
        } else {
            return Ok(());
        };
        self.record_message(handle, turn_id, progress, &arrived.text, Some(by))?;
        progress.answers.note = Some(Box::new(situation::answer_note(
            source,
            &with_calls(said, arrived.calls.iter()),
        )));
        Ok(())
    }
}

/// What `result`'s provider now holds in its cache, which the next call's prompt
/// begins with.
pub(super) fn now_cached(result: &InferenceResult) -> u64 {
    let usage = &result.usage;
    usage
        .cached_input_tokens
        .unwrap_or_default()
        .saturating_add(usage.cache_write_tokens.unwrap_or_default())
}

/// `said`, with the calls of the answer cut off that were whole: none ran, and
/// its model would otherwise not know what it had asked for.
pub(super) fn with_calls<'c>(said: &str, calls: impl Iterator<Item = &'c ToolCall>) -> String {
    let whole: Vec<&ToolCall> = calls
        .filter(|call| crate::action::arguments_complete(&call.arguments))
        .collect();
    if whole.is_empty() {
        return said.to_owned();
    }
    let mut said = format!(
        "{said}\n\nThese of its calls were whole, and did not run either; make again those you \
         still want:"
    );
    for call in whole.iter().take(CALLS_SHOWN) {
        let shown: String = call.arguments.chars().take(ARGUMENTS_SHOWN).collect();
        let cut = if shown.len() < call.arguments.len() {
            " [cut short here]"
        } else {
            ""
        };
        said.push_str(&format!("\n- {} {shown}{cut}", call.name));
    }
    if whole.len() > CALLS_SHOWN {
        said.push_str(&format!("\n- and {} more", whole.len() - CALLS_SHOWN));
    }
    said
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(arguments: &str) -> ToolCall {
        ToolCall {
            call_id: "1".into(),
            name: "files.write".into(),
            arguments: arguments.into(),
        }
    }

    // A model whose answer was cut off is told which of its calls were whole,
    // each bounded, and never one that was not.
    #[test]
    fn a_model_is_told_which_of_its_calls_were_whole_and_did_not_run() {
        let long = format!("{{\"text\":\"{}\"}}", "x".repeat(2_000));
        let calls = [call("{\"text\":\"a\"}"), call(&long), call("{\"text\":\"b")];
        let said = with_calls("Cut off.", calls.iter());
        assert!(said.contains("- files.write {\"text\":\"a\"}\n"), "{said}");
        assert!(said.contains("[cut short here]"), "{said}");
        assert!(said.len() < 1_000 && !said.contains("\"b"), "{said}");
        assert_eq!(with_calls("Cut off.", calls[2..].iter()), "Cut off.");
        let many: Vec<ToolCall> = (0..11).map(|_| call("{}")).collect();
        assert!(with_calls("Cut off.", many.iter()).ends_with("and 3 more"));
    }
}
