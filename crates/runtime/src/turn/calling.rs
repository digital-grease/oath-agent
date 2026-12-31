//! One call of a turn's model: recorded as it starts, made, costed, and ended
//! where the turn is cancelled while it is in flight.
//!
//! A call that answers and one that goes on with an answer cut off
//! (`super::going_on`) are made alike, and so are recorded and charged alike.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use oath_core::event::{DomainEvent, NewEvent, StreamRef, Thinking, TransientEvent};
use oath_core::ids::{ContextManifestId, DeploymentId, InvocationId, RouteDecisionId, TurnId};
use oath_core::inference::{
    AdmittedSpend, Billing, InferenceInvocation, InvocationStatus, RetryReason, Usage,
};
use oath_inference::ProviderError;
use oath_inference::catalog::priced;
use oath_inference::contract::{InferenceRequest, InferenceResult, ProviderAdapter, StreamEvent};
use oath_inference::health::{Passing, Place};
use oath_inference::routing::Returning;
use oath_store::StateMutation;

use super::{
    InvocationCompletion, SessionHandle, StopReason, TurnProgress, TurnRunner, carried_counts,
    provider_words, waiting,
};
use crate::budget::TurnBudget;
use crate::error::RuntimeResult;

/// How long a model takes to write one token, in thousandths of a second, as an answer its
/// person ended is charged for what its model may have thought unseen. **Provisional**: 200 in a
/// second, as many as the fastest of the large models write.
const WRITES_ONE_IN_MS: u64 = 5;

/// A call as it starts.
pub(super) struct Starting {
    pub(super) invocation_id: InvocationId,
    pub(super) route_decision_id: RouteDecisionId,
    pub(super) context_manifest_id: ContextManifestId,
    pub(super) attempt_index: u32,
    /// The attempt it retries and why that ended, where it retries one.
    pub(super) retry: Option<(InvocationId, RetryReason)>,
    /// The call whose answer it goes on with, where it goes on with one.
    pub(super) continues: Option<InvocationId>,
    /// The most it may cost: what the turn charges for it where what it was
    /// billed is not known.
    pub(super) admitted: AdmittedSpend,
}

/// A call to make, admitted and recorded.
pub(super) struct Calling<'c> {
    pub(super) deployment_id: DeploymentId,
    pub(super) adapter: &'c Arc<dyn ProviderAdapter>,
    pub(super) request: InferenceRequest,
    /// Its place among the calls about to go to its deployment.
    pub(super) place: Place<'c>,
    /// Why it is refused rather than sent, where what it holds says it would
    /// only be refused.
    pub(super) refused: Option<ProviderError>,
    /// What the host estimated of its input.
    pub(super) estimated_input: u64,
    /// The most it may cost, which the turn is charged where its person's
    /// words end it.
    pub(super) admitted: AdmittedSpend,
}

/// What a stream brings a person as it arrives.
enum Arriving {
    /// A piece of the answer.
    Text(String),
    /// A piece of what the model says beside it.
    Thinking(Thinking, String),
}

impl TurnRunner<'_> {
    /// Record that a call starts.
    pub(super) fn start_invocation(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        starting: &Starting,
    ) -> RuntimeResult<()> {
        let &Starting {
            invocation_id,
            route_decision_id,
            context_manifest_id,
            attempt_index,
            retry,
            continues,
            admitted,
        } = starting;
        let (retry_of_invocation_id, retry_reason) = retry.unzip();
        let contract = progress.output_contract.as_ref();
        let invocation = InferenceInvocation {
            id: invocation_id,
            route_decision_id,
            context_manifest_id,
            status: InvocationStatus::Started,
            started_at: self.clock.now(),
            completed_at: None,
            usage: Usage::default(),
            finish_reason: None,
            provider_request_id: None,
            provider_response_id: None,
            provider_state_ref: None,
            // Known only once the answer is in: set by `close_invocation`, and
            // only if a value was produced.
            structured_output_mechanism: None,
            // The exact schema requested, so an old invocation can be
            // re-validated.
            output_schema_artifact_ref: contract.map(|c| c.artifact_id),
            output_schema_digest: contract.map(|c| c.digest.clone()),
            attempt_index,
            retry_of_invocation_id,
            retry_reason,
            error_class: None,
            // Known only once the answer is in: set by `close_invocation`.
            reasoning_carried: None,
            admitted: Some(admitted),
            billing: None,
            continues_invocation_id: continues,
        };
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::inference(invocation_id),
                    self.clock.now(),
                    DomainEvent::InferenceInvocationStarted(
                        oath_core::event::InferenceInvocationStarted {
                            invocation_id,
                            route_decision_id,
                            context_manifest_id,
                            attempt_index,
                            retry_of_invocation_id,
                            retry_reason,
                            admitted: Some(admitted),
                            continues_invocation_id: continues,
                        },
                    ),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::InsertInferenceInvocation(Box::new(
                    invocation,
                ))],
            )?
            .id;
        Ok(())
    }

    /// Make `calling`, the call recorded as started last: its answer or how it
    /// failed, costed, and how long it took; nothing where the turn was
    /// cancelled, the call then ended and charged for as far as it is known to
    /// have got, or where its person had the turn hear them at once, which
    /// leaves what had arrived in [`TurnProgress::spoken_over`].
    ///
    /// A cancellation that arrives while the call is in flight abandons it, asks
    /// the provider to stop, and records the invocation as cancelled. Partial
    /// output is never final. One of the host's model slots is held for the call
    /// and no longer: a turn waiting on anything else holds none. How long it
    /// took is timed from the slot's grant, so a wait for one is not counted
    /// against the deployment. A deployment with slots of its own is waited for
    /// first, so a busy local server holds none of the host's.
    pub(super) async fn called(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        calling: Calling<'_>,
    ) -> Result<Option<(Result<InferenceResult, ProviderError>, Duration)>, StopReason> {
        let Calling {
            deployment_id,
            adapter,
            request,
            place,
            refused,
            estimated_input,
            admitted,
        } = calling;
        let invocation_id = request.invocation_id;
        let mut began = None;
        let entry = self.router.registry().get(deployment_id);
        let (looked, pages) = (&progress.looked, &progress.pages);
        let arrived = std::sync::Mutex::new(String::new());
        let mut told = false;
        let answered = tokio::select! {
            answered = async {
                let _deployment_slot = match entry {
                    Some(entry) => entry.slot().await,
                    None => None,
                };
                let _slot = self.model_slots.acquire().await.ok();
                began = Some(self.clock.now());
                // The invocation is recorded started and no answer is.
                oath_core::failpoint!("inference.calling");
                // Its place is its own until its provider has taken it, and
                // counts it in what it says is left.
                let mut place = Some(place);
                let opened = |allowances: &[oath_inference::allowance::Allowance]| {
                    self.router
                        .health()
                        .allowed(deployment_id, allowances, self.clock.now());
                    drop(place.take());
                };
                if let Some(refused) = refused {
                    return Err(refused);
                }
                // Streamed, what it says published as it arrives, transient:
                // the answer is what the completion carries, as an invoked
                // call's is. What it says it took from a file is looked for as
                // it says so, and shown as the message will be recorded.
                let read = |id| self.words_kept(id);
                let cites = crate::citing::Cites {
                    looked,
                    pages,
                    read: &read,
                };
                let mut settling = crate::citing::Settling::default();
                let show = |text: String| {
                    if !text.is_empty() {
                        if let Ok(mut arrived) = arrived.lock() {
                            arrived.push_str(&text);
                        }
                        self.publish(handle, turn_id, invocation_id, Arriving::Text(text));
                    }
                };
                let answered = streamed(adapter.as_ref(), request, opened, |arriving| {
                    match arriving {
                        Arriving::Text(text) => show(settling.push(&cites, &text)),
                        other => self.publish(handle, turn_id, invocation_id, other),
                    }
                })
                .await;
                show(settling.finish());
                answered
            } => Some(answered),
            () = self.cancellation.cancelled() => None,
            () = self.told_now(handle, turn_id) => {
                told = true;
                None
            }
        };
        let latency = began.map_or_else(Default::default, |began| {
            self.clock.now().saturating_duration_since(began)
        });
        if let Some(Err(error)) = &answered {
            self.router
                .health()
                .allowed(deployment_id, error.allowances(), self.clock.now());
        }
        // A usage its provider did not cost is costed at the deployment's
        // configured price, before anything records or charges it.
        let pricing = entry.and_then(|entry| entry.deployment.pricing.clone());
        let answered = answered.map(|answered| match answered {
            Ok(mut result) => {
                result.usage = priced(result.usage, pricing.as_ref());
                Ok(result)
            }
            Err(mut error) => {
                if let Some(usage) = error.usage.as_deref_mut() {
                    *usage = priced(*usage, pricing.as_ref());
                }
                Err(error)
            }
        });
        let Some(answered) = answered else {
            let _ = adapter.cancel(invocation_id).await;
            // A cancelled call says nothing of its deployment: an open
            // circuit's trial it was is given back.
            self.router.health().release_trial(deployment_id);
            // Cancelled in flight, once its slots were granted and the call
            // made: its request may have been sent, and billed, up to what it
            // was admitted. Cancelled while it waited for a slot, it was never
            // made. The turn ends here, so the record says which, for whatever
            // counts the turn's spend.
            let told = told && !self.cancellation.is_cancelled();
            let words = arrived.into_inner().unwrap_or_default();
            // Its person's words ended it, and the turn goes on: what it is
            // charged is what it can have written by then, and not all it
            // might have, which would leave the turn nothing to go on with.
            let spent = (told && began.is_some()).then(|| {
                let written = adapter
                    .estimate_text_tokens(&words)
                    .max(u64::try_from(latency.as_millis()).unwrap_or(u64::MAX) / WRITES_ONE_IN_MS)
                    .min(admitted.output_tokens);
                let spent = AdmittedSpend::at(admitted.input_tokens, written, pricing.as_ref());
                Usage {
                    input_tokens: spent.input_tokens,
                    output_tokens: spent.output_tokens,
                    cost_micros: spent.cost_micros,
                    cost_source: spent
                        .cost_micros
                        .map(|_| oath_core::inference::CostSource::Price),
                    ..Usage::default()
                }
            });
            self.close_invocation(
                handle,
                turn_id,
                progress,
                invocation_id,
                match spent {
                    Some(spent) => InvocationCompletion::cancelled_after(spent, Billing::Reported),
                    None => InvocationCompletion::cancelled(if began.is_some() {
                        Billing::AtMost
                    } else {
                        Billing::NotSent
                    }),
                },
            )?;
            if told {
                progress.spoken_over = Some(words);
                if let Some(spent) = spent {
                    progress.crossed = budget.record_usage(&spent).err();
                }
            }
            return Ok(None);
        };
        // Where the call's connection went is where its deployment is, and a
        // change is recorded before anything routes again.
        crate::models::record_place(
            self.writer,
            self.clock.now(),
            self.router,
            deployment_id,
            match &answered {
                Ok(result) => result.reached,
                Err(error) => error.reached,
            },
            Some(progress.last_event),
        )?;
        // A Chat Completions deployment that reports far fewer input tokens
        // than were sent cut the prompt short without saying so, the policy and
        // the task's state at its front lost. The answer is not acted on: the
        // attempt fails as the overflow it was, the window it served kept for
        // routing and compiling.
        let answered = self.silent_overflow(deployment_id, estimated_input, answered);
        // A cancellation raised as the answer arrived wins over it: the answer
        // is not acted on, and its usage is still accounted for.
        if self.cancellation.is_cancelled() {
            self.router.health().release_trial(deployment_id);
            // Closed before anything is charged, so a charge that stops the
            // turn never leaves the call open for recovery to end.
            self.close_invocation(
                handle,
                turn_id,
                progress,
                invocation_id,
                InvocationCompletion::cancelled_after(
                    answered.as_ref().map_or_else(
                        |error| error.usage.as_deref().copied().unwrap_or_default(),
                        |r| r.usage,
                    ),
                    answered
                        .as_ref()
                        .map_or_else(|error| error.billed.into(), |_| Billing::Reported),
                )
                .carrying(answered.as_ref().ok().and_then(carried_counts)),
            )?;
            if let Ok(result) = &answered {
                budget
                    .record_usage(&result.usage)
                    .map_err(StopReason::Budget)?;
            }
            return Ok(None);
        }
        Ok(Some((answered, latency)))
    }

    /// Tell every client what arrived of the call `invocation_id`.
    fn publish(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        invocation_id: InvocationId,
        arriving: Arriving,
    ) {
        let (session_id, agent_id) = (handle.session_id, handle.agent_id);
        self.writer.publish_transient(match arriving {
            Arriving::Text(text) => {
                TransientEvent::ModelTextDelta(oath_core::event::ModelTextDelta {
                    session_id,
                    turn_id,
                    agent_id,
                    invocation_id,
                    text,
                })
            }
            Arriving::Thinking(said, text) => {
                TransientEvent::ModelThinkingDelta(oath_core::event::ModelThinkingDelta {
                    session_id,
                    turn_id,
                    agent_id,
                    invocation_id,
                    said,
                    text,
                })
            }
        });
    }

    /// The limit that passes `deployment_id` is held out for, where the turn
    /// waits for one. `error`, which failed on it and named no wait, is given the
    /// time that is left of it.
    pub(super) fn held_out(
        &self,
        deployment_id: DeploymentId,
        error: &mut ProviderError,
    ) -> Option<Passing> {
        let now = self.clock.now();
        let passing = self
            .waits()
            .then(|| self.router.health().returns(deployment_id, now))
            .flatten()?;
        let held = passing.at.saturating_duration_since(now);
        error.retry_after_ms = error
            .retry_after_ms
            .or_else(|| u64::try_from(held.as_millis()).ok());
        Some(passing)
    }

    /// Wait `wait` before the call `failed` is made again on `deployment_id`,
    /// held out for `passing` where it is. Says whether the wait was seen
    /// through, rather than the turn cancelled in it.
    #[expect(
        clippy::too_many_arguments,
        reason = "a turn's every step is told whose turn it is and where it stands"
    )]
    pub(super) async fn wait_to_retry(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        deployment_id: DeploymentId,
        failed: InvocationId,
        wait: Duration,
        passing: Option<Passing>,
    ) -> RuntimeResult<bool> {
        let wait = if passing.is_some() {
            waiting::uneven(wait, failed)
        } else {
            wait
        };
        if let Some(passing) = passing.filter(|_| wait >= waiting::TOLD) {
            let until = self.clock.now().saturating_add(wait);
            let returning = Returning {
                deployment_id,
                class: passing.class,
                at: passing.at,
                said: passing.said,
            };
            self.record_waiting(handle, turn_id, progress, &returning, until)?;
        }
        // Read before it sleeps, since the clock may be set back while it does.
        let hold = passing
            .filter(|passing| passing.at.saturating_duration_since(self.clock.now()) <= wait);
        if !wait.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.cancellation.cancelled() => return Ok(false),
            }
        }
        if let Some(hold) = hold {
            self.router.health().waited_out(deployment_id, hold.at);
        }
        Ok(true)
    }
}

/// Run `request` as a stream, handing each piece of what it says to `arriving`
/// as it arrives, and what the provider said was left of its limits as it took
/// the call to `opened`, and return the answer its completion carries: the same
/// result an invoked call returns, since the adapters build both from one
/// reading. Text from a call that then fails was never an answer. A failure's
/// words are the provider's, so each is [`provider_words`].
async fn streamed(
    adapter: &dyn ProviderAdapter,
    request: InferenceRequest,
    mut opened: impl FnMut(&[oath_inference::allowance::Allowance]),
    mut arriving: impl FnMut(Arriving),
) -> Result<InferenceResult, ProviderError> {
    let mut stream = adapter.stream(request).await.map_err(provider_words)?;
    let mut answer = None;
    while let Some(event) = stream.next().await {
        match event.map_err(provider_words)? {
            StreamEvent::Opened { allowances } => opened(&allowances),
            StreamEvent::TextDelta { text } if !text.is_empty() => arriving(Arriving::Text(text)),
            StreamEvent::ProgressDelta { text } if !text.is_empty() => {
                arriving(Arriving::Thinking(Thinking::Progress, text));
            }
            StreamEvent::ReasoningSummaryDelta { text } if !text.is_empty() => {
                arriving(Arriving::Thinking(Thinking::Reasoning, text));
            }
            StreamEvent::Completed(result) => answer = Some(*result),
            _ => {}
        }
    }
    answer.ok_or_else(|| {
        ProviderError::new(
            oath_inference::ErrorClass::Unknown,
            "the model's stream ended without an answer",
        )
    })
}
