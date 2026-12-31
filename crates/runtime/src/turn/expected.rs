//! What a call is expected to send, before it is made.
//!
//! The host estimates it from the text, corrected by what its deployment
//! counted of its latest calls, and an image by its provider's own rule. That
//! is near enough for nearly every call. Where being a little wrong would send a
//! prompt its window cannot hold, pass a ceiling, or cost a price higher than a
//! person was told of, the provider is asked to count it, which generates
//! nothing.

use std::sync::Arc;

use oath_core::event::{DomainEvent, EventType};
use oath_core::ids::DeploymentId;
use oath_core::inference::{Pricing, ServingNote};
use oath_inference::contract::{InferenceRequest, InferenceResult, ProviderAdapter};
use oath_store::EventQuery;

use super::{SessionHandle, TurnRunner};
use crate::budget::TurnBudget;

/// How far a corrected estimate may still be from the provider's count, as a
/// divisor of it. **Provisional**: the densest of a deployment's latest calls
/// corrects it, so a miss by more than an eighth is a prompt unlike any of them.
const MISS: u64 = 8;

/// What a call is expected to send.
#[derive(Debug, Clone, Copy)]
pub(super) struct Expected {
    /// Its prompt, in tokens: what it is admitted, paced and priced by.
    pub(super) input: u64,
    /// The host's own estimate, uncorrected, which corrections are read
    /// against.
    pub(super) estimated: u64,
    /// Of either, its images, which no correction touches.
    pub(super) images: u64,
    /// Whether its provider counted it.
    pub(super) counted: bool,
}

impl TurnRunner<'_> {
    /// What `request` to `deployment_id` is expected to send, its window
    /// `context_limit` and its price `pricing`.
    pub(super) async fn expected(
        &self,
        adapter: &Arc<dyn ProviderAdapter>,
        deployment_id: DeploymentId,
        request: &InferenceRequest,
        context_limit: u64,
        budget: &TurnBudget,
        pricing: Option<&Pricing>,
    ) -> Expected {
        let estimated = adapter.estimate_input_tokens(request).unwrap_or(0);
        let images = request
            .context
            .messages
            .iter()
            .flat_map(|message| &message.attachments)
            .map(|attachment| adapter.estimate_attachment_tokens(attachment))
            .fold(0_u64, u64::saturating_add)
            .min(estimated);
        let health = self.router.health();
        let text = oath_inference::health::scaled(
            estimated - images,
            health.estimate_scale(deployment_id),
        );
        let mut expected = Expected {
            input: text.saturating_add(images),
            estimated,
            images,
            counted: false,
        };
        let near = |line: u64| expected.input.abs_diff(line) <= line / MISS;
        let output_limit = adapter.constraints().output_limit;
        let crosses = expected.input > context_limit
            || near(context_limit)
            || pricing
                .and_then(|pricing| pricing.long)
                .is_some_and(|long| near(long.over_input_tokens))
            || budget
                .admit_call(
                    expected.input.saturating_add(expected.input / MISS),
                    output_limit,
                    pricing,
                )
                .is_err();
        if !crosses {
            return expected;
        }
        let counted = tokio::select! {
            counted = adapter.count_input_tokens(request) => counted,
            () = self.cancellation.cancelled() => None,
        };
        if let Some(counted) = counted.filter(|counted| *counted > 0) {
            expected.input = counted;
            expected.counted = true;
            self.measured(deployment_id, &expected, counted);
        }
        expected
    }

    /// What `deployment_id` answered corrects what its next call is expected to
    /// send and to be charged.
    pub(super) fn learn_from(
        &self,
        deployment_id: DeploymentId,
        expected: &Expected,
        result: &InferenceResult,
    ) {
        if !result.usage.provider_reported {
            return;
        }
        self.measured(deployment_id, expected, result.usage.sent_input_tokens());
        self.router
            .health()
            .charged(deployment_id, result.usage.price_percent);
    }

    fn measured(&self, deployment_id: DeploymentId, expected: &Expected, counted: u64) {
        self.router.health().measure_estimate(
            deployment_id,
            counted.saturating_sub(expected.images),
            expected.estimated - expected.images,
        );
    }

    /// Whether the agent's last call to the deployment named `name` was no
    /// longer than `over`, as far as the ledger says, so that one that is now
    /// passes it anew: it was told since of none, or has sent less since.
    pub(super) fn newly_long(&self, handle: &SessionHandle, name: &str, over: u64) -> bool {
        let read = |query: EventQuery| {
            self.events
                .read(&query)
                .unwrap_or_default()
                .into_iter()
                .filter(|event| event.agent_id == Some(handle.agent_id))
                .collect::<Vec<_>>()
        };
        let told = read(EventQuery {
            event_type: Some(
                EventType::new("inference.noted").expect("a built-in event type name is valid"),
            ),
            ..EventQuery::for_session(handle.session_id)
        })
        .into_iter()
        .rfind(|event| {
            matches!(
                &event.payload,
                DomainEvent::InferenceNoted(noted)
                    if noted.deployment == name
                        && matches!(noted.note, ServingNote::LongPrompt { .. })
            )
        });
        let Some(told) = told else {
            return true;
        };
        read(EventQuery {
            after_global_seq: Some(told.global_seq),
            event_type: Some(
                EventType::new("inference.invocation.completed")
                    .expect("a built-in event type name is valid"),
            ),
            ..EventQuery::for_session(handle.session_id)
        })
        .into_iter()
        .any(|event| {
            matches!(
                &event.payload,
                DomainEvent::InferenceInvocationCompleted(completed)
                    if (1..=over).contains(&completed.usage.sent_input_tokens())
            )
        })
    }
}
