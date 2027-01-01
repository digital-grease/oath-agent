//! A deterministic scripted model.
//!
//! > The test suite MUST support a provider-neutral scripted/fake model for
//! > deterministic agent-loop testing.
//!
//! The design distinguishes sealed replay — reusing captured outcomes to test
//! runtime logic deterministically — from live reenactment. This is the
//! machinery for the first: a [`ScriptedModel`] answers from a fixed script, so
//! a test asserts on the runtime's behaviour and never on a model's mood.
//!
//! # What it is deliberately not
//!
//! It is not a mock that records calls and returns `Default`. It implements the
//! real [`ProviderAdapter`] contract, because the point of a test double at this
//! boundary is to exercise the paths a live provider will exercise — including
//! the unhappy ones that are hard to provoke on demand (provider abstraction):
//!
//! * every normalized error class, scripted in one line;
//! * reasoning levels and modalities the model does not support, rejected before
//!   the script is consulted;
//! * a stream that ends in an error rather than a completion
//!   ([`ScriptedTurn::PartialThenFail`]), which is what provider abstraction
//!   turns on — partial output is not final;
//! * cancellation that actually truncates a stream, so a cancelled stream is
//!   distinguishable from a completed one.
//!
//! It also records the [`SemanticContext`] of every invocation, because the
//! agent loop's one non-trivial job is putting a tool result back into the next
//! request with its role and authority intact, and that assertion cannot be
//! written against a message count.

use std::sync::{Arc, Mutex};

use futures_util::stream;

use oath_core::ids::InvocationId;
use oath_core::inference::{FinishReason, Modality, ProviderStateRef, ReasoningIntensity, Usage};

use crate::contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ModelConstraints,
    ProviderAdapter, ReasoningState, SemanticContext, StreamEvent, ToolCall,
};
use crate::error::{ErrorClass, ProviderError};

/// What the scripted model does for one invocation.
#[derive(Debug, Clone, PartialEq)]
pub enum ScriptedTurn {
    /// Produce output and finish.
    Respond(Box<ScriptedResponse>),
    /// Fail with a normalized error class.
    ///
    /// Provoking a `RATE_LIMIT` or a `SAFETY_REFUSAL` against a live provider is
    /// unreliable; here it is one line, which is what makes the fallback paths
    /// testable at all. Billed as the error says: [`ProviderError::new`]'s
    /// unknown, unless it is marked reported or not sent.
    Fail(ProviderError),
    /// Stream part of an answer, then fail.
    ///
    /// A stream that ends in an error rather than a completion is the case
    /// both turn on: partial output must not be treated as final. It is
    /// unscriptable with [`ScriptedTurn::Fail`], which fails before the first
    /// delta.
    PartialThenFail {
        /// What to emit before failing.
        partial: Box<ScriptedResponse>,
        /// How the stream ends.
        error: ProviderError,
    },
}

/// A scripted successful answer.
#[derive(Debug, Clone, PartialEq)]
pub struct ScriptedResponse {
    /// The output items, in order.
    pub items: Vec<InferenceOutputItem>,
    /// Why generation stopped.
    pub finish_reason: FinishReason,
    /// The usage to report. Defaults are filled in from the request when the
    /// script leaves them at zero, so simple scripts stay short.
    pub usage: Usage,
    /// A continuation handle to hand back, when a test needs one.
    pub provider_state: Option<ProviderStateRef>,
    /// The reasoning the answer leaves for its turn's next call, handed back
    /// where the request keeps it ([`InferenceRequest::keeps_reasoning`]).
    pub reasoning_state: Option<ReasoningState>,
    /// A provider request identifier to report, for diagnostics tests.
    pub provider_request_id: Option<String>,
    /// A provider response identifier to report, likewise.
    pub provider_response_id: Option<String>,
    /// Whether its provider goes on with it when asked, cut off as it is: the
    /// call that goes on with it is answered by the script's next turn, whose
    /// items follow this one's.
    pub goes_on: bool,
    /// What its searches of the web found, for a call that may search. A model whose
    /// script holds one searches.
    pub found: Option<Box<crate::search::Found>>,
}

impl ScriptedResponse {
    /// A plain text answer.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            items: vec![InferenceOutputItem::AssistantText { text: text.into() }],
            finish_reason: FinishReason::Stop,
            usage: Usage::default(),
            provider_state: None,
            reasoning_state: None,
            provider_request_id: None,
            provider_response_id: None,
            goes_on: false,
            found: None,
        }
    }

    /// A single tool call.
    #[must_use]
    pub fn tool_call(
        call_id: impl Into<String>,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Self {
        Self {
            items: vec![InferenceOutputItem::ToolCall(ToolCall {
                call_id: call_id.into(),
                name: name.into(),
                arguments: arguments.into(),
            })],
            finish_reason: FinishReason::ToolCall,
            usage: Usage::default(),
            provider_state: None,
            reasoning_state: None,
            provider_request_id: None,
            provider_response_id: None,
            goes_on: false,
            found: None,
        }
    }

    /// A schema-constrained answer.
    #[must_use]
    pub fn structured(value: serde_json::Value) -> Self {
        Self {
            items: vec![InferenceOutputItem::StructuredOutput { value }],
            finish_reason: FinishReason::Stop,
            usage: Usage::default(),
            provider_state: None,
            reasoning_state: None,
            provider_request_id: None,
            provider_response_id: None,
            goes_on: false,
            found: None,
        }
    }

    /// Report this usage instead of the estimate.
    #[must_use]
    pub fn with_usage(mut self, usage: Usage) -> Self {
        self.usage = usage;
        self
    }

    /// Hand back a continuation handle.
    #[must_use]
    pub fn with_provider_state(mut self, state: ProviderStateRef) -> Self {
        self.provider_state = Some(state);
        self
    }

    /// Leave reasoning of `tokens` for the turn's next call, as a reasoning
    /// model's answer does: one item, before the answer's first call, which
    /// it must make. Handed back only where the request keeps it.
    #[must_use]
    pub fn with_reasoning(mut self, tokens: u64) -> Self {
        let calls: Vec<String> = self
            .items
            .iter()
            .filter_map(|item| match item {
                InferenceOutputItem::ToolCall(call) => {
                    Some(crate::wire::wire_name(&call.name).unwrap_or_else(|| call.name.clone()))
                }
                _ => None,
            })
            .collect();
        self.reasoning_state = (!calls.is_empty())
            .then(|| {
                ReasoningState::new(
                    vec![(
                        0,
                        serde_json::json!({
                            "type": "reasoning",
                            "id": "rs_scripted",
                            "summary": [],
                            "encrypted_content": "scripted reasoning",
                        }),
                    )],
                    calls,
                    tokens,
                )
            })
            .flatten();
        self
    }

    /// Cut off at the output limit, by a provider that goes on with it when
    /// asked.
    #[must_use]
    pub const fn that_goes_on(mut self) -> Self {
        self.finish_reason = FinishReason::Length;
        self.goes_on = true;
        self
    }

    /// Turn this into a scripted turn.
    #[must_use]
    pub fn into_turn(self) -> ScriptedTurn {
        ScriptedTurn::Respond(Box::new(self))
    }

    /// Emit this much, then fail the stream.
    #[must_use]
    pub fn then_fail(self, error: ProviderError) -> ScriptedTurn {
        ScriptedTurn::PartialThenFail {
            partial: Box::new(self),
            error,
        }
    }
}

/// What the model was asked, recorded for assertions.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedInvocation {
    /// Which invocation.
    pub invocation_id: InvocationId,
    /// The reasoning level requested.
    pub reasoning: ReasoningIntensity,
    /// The context the model was actually given.
    ///
    /// Kept whole, because the agent loop's one non-trivial job is putting a
    /// tool result back into the next request with its role and authority
    /// intact, promoting a tool observation into a directive role. A message
    /// count cannot express that assertion; the messages can.
    pub context: SemanticContext,
    /// The tools offered.
    pub tool_names: Vec<String>,
    /// Whether the caller supplied a continuation handle.
    pub had_provider_state: bool,
    /// Whether the caller keeps the reasoning an answer leaves.
    pub kept_reasoning: bool,
    /// Whether it goes on with an answer cut off.
    pub went_on: bool,
    /// The most it might write.
    pub max_output_tokens: Option<u64>,
    /// Which of the turn's earlier answers' reasoning it carried, by their
    /// [`crate::contract::CarriedReasoning::response`], in order.
    pub carried_reasoning: Vec<u32>,
    /// Whether a schema was required.
    pub required_structured_output: bool,
    /// The bytes the host gave for the attachments its context names: an
    /// image `artifact.view` showed, in the call after the one that viewed
    /// it and no other.
    pub attachments: Vec<crate::contract::AttachmentContent>,
}

/// A provider adapter that answers from a fixed script.
#[derive(Debug)]
pub struct ScriptedModel {
    name: String,
    constraints: ModelConstraints,
    script: Mutex<std::collections::VecDeque<ScriptedTurn>>,
    recorded: Mutex<Vec<RecordedInvocation>>,
    cancelled: Arc<Mutex<Vec<InvocationId>>>,
    /// How many characters count as one token in this model's accounting.
    ///
    /// A fixed divisor rather than a real tokenizer: the point is a *stable*
    /// number a budgeting test can assert on, not a realistic one.
    chars_per_token: u64,
    /// Whether it searches the web: where its script says what was found.
    searches: bool,
    /// How long it takes over a call that can wait, which it then serves at half the price.
    for_less_after: Option<std::time::Duration>,
}

impl ScriptedModel {
    /// A model that will answer with `script`, in order.
    #[must_use]
    pub fn new(script: Vec<ScriptedTurn>) -> Self {
        let searches = script
            .iter()
            .any(|turn| matches!(turn, ScriptedTurn::Respond(answer) if answer.found.is_some()));
        Self {
            searches,
            for_less_after: None,
            name: "scripted".to_owned(),
            constraints: ModelConstraints {
                context_limit: 128_000,
                output_limit: 8_192,
                supported_modalities: vec![Modality::Text],
                supported_reasoning: vec![
                    ReasoningIntensity::Off,
                    ReasoningIntensity::Low,
                    ReasoningIntensity::Medium,
                    ReasoningIntensity::High,
                ],
                supports_tools: true,
                supports_structured_output: true,
                image_long_edge: None,
            },
            script: Mutex::new(script.into()),
            recorded: Mutex::new(Vec::new()),
            cancelled: Arc::new(Mutex::new(Vec::new())),
            chars_per_token: 4,
        }
    }

    /// A model that answers `text` once.
    #[must_use]
    pub fn answering(text: impl Into<String>) -> Self {
        Self::new(vec![ScriptedResponse::text(text).into_turn()])
    }

    /// Give the model a different name, as recorded on route decisions.
    #[must_use]
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Narrow what the model claims to support.
    ///
    /// Used to test that the runtime respects and does not send a reasoning
    /// level the model never advertised.
    #[must_use]
    pub fn with_constraints(mut self, constraints: ModelConstraints) -> Self {
        self.constraints = constraints;
        self
    }

    /// Serve a call that can wait at half the price, `after` so long.
    #[must_use]
    pub const fn for_less(mut self, after: Option<std::time::Duration>) -> Self {
        self.for_less_after = after;
        self
    }

    /// Count tokens at `chars_per_token` characters each, so a test can give
    /// two deployments different tokenizers.
    #[must_use]
    pub fn with_chars_per_token(mut self, chars_per_token: u64) -> Self {
        self.chars_per_token = chars_per_token.max(1);
        self
    }

    /// Everything the model was asked, in order.
    #[must_use]
    pub fn invocations(&self) -> Vec<RecordedInvocation> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The invocations `cancel` was called for.
    #[must_use]
    pub fn cancellations(&self) -> Vec<InvocationId> {
        self.cancelled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// How many scripted turns are still unused.
    ///
    /// A test that expected three model calls and left two turns unused has a
    /// bug the assertion on the final answer would not have caught.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.script.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn record(&self, request: &InferenceRequest) {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedInvocation {
                invocation_id: request.invocation_id,
                reasoning: request.reasoning,
                context: request.context.clone(),
                tool_names: request.tools.iter().map(|t| t.name.clone()).collect(),
                had_provider_state: request.provider_state.is_some(),
                kept_reasoning: request.keeps_reasoning,
                went_on: request.continuing.is_some(),
                max_output_tokens: request.max_output_tokens,
                carried_reasoning: request
                    .carried_reasoning
                    .iter()
                    .map(|carried| carried.response)
                    .collect(),
                required_structured_output: request.output_schema.is_some(),
                attachments: request.attachments.clone(),
            });
    }

    fn next_turn(&self) -> Result<ScriptedTurn, ProviderError> {
        /// What a call past the script's end is told.
        const RAN_OUT: &str = "the scripted model ran out of turns: the runtime made more model \
                               calls than the test scripted";
        self.script
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            // An exhausted script means the runtime made an unplanned call. That
            // is a test failure, so it must be loud rather than a default answer.
            .ok_or_else(|| ProviderError::new(ErrorClass::InvalidRequest, RAN_OUT).not_sent())
    }

    /// Validate a request the way a real adapter would, before answering:
    /// a request refused here was never sent.
    fn precheck(&self, request: &InferenceRequest) -> Result<(), ProviderError> {
        self.checked(request).map_err(ProviderError::not_sent)
    }

    /// [`Self::precheck`]'s checks, their failures not yet marked.
    fn checked(&self, request: &InferenceRequest) -> Result<(), ProviderError> {
        if !self.constraints.supports_reasoning(request.reasoning) {
            return Err(ProviderError::new(
                ErrorClass::UnsupportedParameter,
                format!(
                    "this model does not support reasoning level {:?}",
                    request.reasoning
                ),
            ));
        }
        if request.output_schema.is_some() && !self.constraints.supports_structured_output {
            return Err(ProviderError::new(
                ErrorClass::UnsupportedParameter,
                "this model does not support structured output",
            ));
        }
        if !request.tools.is_empty() && !self.constraints.supports_tools {
            return Err(ProviderError::new(
                ErrorClass::InvalidToolSchema,
                "this model does not support tools",
            ));
        }
        let estimated = self.estimate_input_tokens(request)?;
        if estimated > self.constraints.context_limit {
            return Err(ProviderError::new(
                ErrorClass::ContextOverflow,
                format!(
                    "{estimated} estimated input tokens exceed the {} token limit",
                    self.constraints.context_limit
                ),
            )
            .with_reported_input_tokens(estimated));
        }
        for message in &request.context.messages {
            for attachment in &message.attachments {
                if !self
                    .constraints
                    .supported_modalities
                    .contains(&attachment.modality)
                {
                    return Err(ProviderError::new(
                        ErrorClass::UnsupportedParameter,
                        format!("this model does not accept {:?} input", attachment.modality),
                    ));
                }
                // As a live adapter does: an image named whose bytes the host
                // did not give, or whose bytes are not the image it is named
                // as, is refused, never answered without it.
                let given = request.content_of(attachment).is_some_and(|content| {
                    oath_core::image::inspect(&content.media_type, &content.bytes).is_ok_and(
                        |facts| {
                            oath_core::image::viewable(&attachment.mime_type)
                                == Some(facts.media_type)
                        },
                    )
                });
                if attachment.whole.is_some() && request.content_of(attachment).is_none() {
                    return Err(ProviderError::new(
                        ErrorClass::InvalidRequest,
                        format!("{} is named without its bytes", attachment.artifact_id),
                    ));
                }
                if attachment.modality == Modality::Image && !given {
                    return Err(ProviderError::new(
                        ErrorClass::InvalidRequest,
                        format!(
                            "image {} is named without the bytes of the image it is named as",
                            attachment.artifact_id
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Turn one scripted response into a full [`InferenceResult`].
    ///
    /// Shared by `invoke` and `stream` so the two cannot drift: the same script
    /// must produce the same completion whichever way it is consumed.
    fn finish(
        &self,
        request: &InferenceRequest,
        scripted: ScriptedResponse,
    ) -> Result<InferenceResult, ProviderError> {
        let mut usage = scripted.usage;
        if usage == Usage::default() {
            let output_chars: usize = scripted
                .items
                .iter()
                .map(|item| match item {
                    InferenceOutputItem::AssistantText { text }
                    | InferenceOutputItem::Progress { text }
                    | InferenceOutputItem::ReasoningSummary { text }
                    | InferenceOutputItem::Refusal { message: text, .. } => text.len(),
                    InferenceOutputItem::ToolCall(call) => call.arguments.len(),
                    InferenceOutputItem::StructuredOutput { value } => value.to_string().len(),
                })
                .sum();
            usage = Usage {
                input_tokens: self.estimate_input_tokens(request)?,
                output_tokens: output_chars as u64 / self.chars_per_token,
                provider_reported: true,
                ..Usage::default()
            };
        }
        // A scripted answer kept nothing only where its script gave none.
        let reasoning_unkept = (request.keeps_reasoning && scripted.reasoning_state.is_none())
            .then_some(crate::contract::ReasoningUnkept::Absent {
                counted: usage.reasoning_tokens,
            });
        // What it goes on with, and then its own: text cut inside a block is
        // that block's again.
        let mut items: Vec<InferenceOutputItem> = request
            .continuing
            .as_ref()
            .and_then(|unfinished| unfinished.state::<Vec<InferenceOutputItem>>())
            .cloned()
            .unwrap_or_default();
        for item in scripted.items {
            match (items.last_mut(), item) {
                (
                    Some(InferenceOutputItem::AssistantText { text: before }),
                    InferenceOutputItem::AssistantText { text },
                ) => before.push_str(&text),
                (_, item) => items.push(item),
            }
        }
        let unfinished = scripted
            .goes_on
            .then(|| crate::contract::Unfinished::new(items.clone()));
        Ok(InferenceResult {
            invocation_id: request.invocation_id,
            items,
            finish_reason: scripted.finish_reason,
            usage,
            provider_request_id: scripted.provider_request_id,
            provider_response_id: scripted.provider_response_id,
            provider_state: scripted.provider_state,
            reasoning_state: scripted.reasoning_state.filter(|_| request.keeps_reasoning),
            // What it was sent of earlier answers' reasoning, every item kept.
            reasoning_carried: request
                .carried_reasoning
                .iter()
                .any(|carried| carried.fits)
                .then(|| crate::contract::ReasoningCarried {
                    sent: request
                        .carried_reasoning
                        .iter()
                        .filter(|carried| carried.fits)
                        .map(|carried| carried.state.len())
                        .sum(),
                    withheld: Vec::new(),
                    let_go: Vec::new(),
                }),
            reasoning_unkept,
            learned: None,
            unfinished,
            allowances: Vec::new(),
            // The scripted model connects nowhere.
            reached: None,
            found: scripted.found.filter(|_| request.searching.is_some()),
        })
    }

    fn answer(&self, request: &InferenceRequest) -> Result<InferenceResult, ProviderError> {
        self.record(request);
        self.precheck(request)?;
        match self.next_turn()? {
            ScriptedTurn::Fail(error) => Err(error),
            // A partial-then-fail turn has no non-streaming meaning: there is no
            // way to return both an answer and an error.
            ScriptedTurn::PartialThenFail { error, .. } => Err(error),
            ScriptedTurn::Respond(scripted) => self.finish(request, *scripted),
        }
    }
}

#[async_trait::async_trait]
impl ProviderAdapter for ScriptedModel {
    fn name(&self) -> &str {
        &self.name
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::Scripted
    }

    fn constraints(&self) -> ModelConstraints {
        self.constraints.clone()
    }

    fn searches(&self) -> crate::search::Searches {
        if self.searches {
            crate::search::Searches::Itself
        } else {
            crate::search::Searches::Never
        }
    }

    /// A PDF, and a minute of sound, where it is declared to take one.
    fn files_taken(&self) -> crate::files::FilesTaken {
        crate::files::FilesTaken {
            pdf: Some(crate::files::Most {
                kinds: crate::files::PDF,
                bytes: self.attached_bytes(),
                pages: 100,
                millis: 0,
                tokens: oath_core::image::ESTIMATED_IMAGE_TOKENS,
            }),
            sound: Some(crate::files::Most {
                kinds: &["audio/wav"],
                bytes: self.attached_bytes(),
                pages: 0,
                millis: 60_000,
                tokens: 32,
            }),
            ..crate::files::FilesTaken::default()
        }
        .of(&self.constraints.supported_modalities)
    }

    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.chars().count() as u64).div_ceil(self.chars_per_token)
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        let chars: usize = request
            .context
            .messages
            .iter()
            .map(|m| m.content.len())
            .chain(
                request
                    .tools
                    .iter()
                    .map(|t| t.description.len() + t.name.len()),
            )
            .sum();
        // Each image as the contract prices one, not by its bytes.
        let images = request
            .context
            .messages
            .iter()
            .flat_map(|message| &message.attachments)
            .map(|attachment| self.estimate_attachment_tokens(attachment))
            .fold(0_u64, u64::saturating_add);
        Ok((chars as u64 / self.chars_per_token).saturating_add(images))
    }

    fn serves_for_less(&self) -> bool {
        self.for_less_after.is_some()
    }

    async fn invoke(&self, request: InferenceRequest) -> Result<InferenceResult, ProviderError> {
        match self.for_less_after.filter(|_| request.can_wait.is_some()) {
            None => self.answer(&request),
            Some(after) => {
                tokio::time::sleep(after).await;
                let mut answered = self.answer(&request)?;
                answered.usage.price_percent = Some(50);
                Ok(answered)
            }
        }
    }

    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, ProviderError> {
        self.record(&request);
        self.precheck(&request)?;
        let at_less = self.for_less_after.filter(|_| request.can_wait.is_some());
        if let Some(after) = at_less {
            tokio::time::sleep(after).await;
        }

        // Streaming and non-streaming must agree on the same script, so a test
        // can switch between them freely.
        let (scripted, trailing_error) = match self.next_turn()? {
            ScriptedTurn::Fail(error) => return Err(error),
            ScriptedTurn::Respond(scripted) => (scripted, None),
            ScriptedTurn::PartialThenFail { partial, error } => (partial, Some(error)),
        };
        // What this call writes, and not what it goes on with.
        let written = scripted.items.clone();
        let mut response = self.finish(&request, *scripted)?;
        if at_less.is_some() {
            response.usage.price_percent = Some(50);
        }

        let mut events: Vec<Result<StreamEvent, ProviderError>> = Vec::new();
        for item in &written {
            match item {
                InferenceOutputItem::AssistantText { text } => {
                    // Split on a fixed boundary so the delta sequence is stable
                    // across runs; a random split would make snapshots flaky.
                    for chunk in chunk_text(text, 8) {
                        events.push(Ok(StreamEvent::TextDelta { text: chunk }));
                    }
                }
                InferenceOutputItem::Progress { text } => {
                    events.push(Ok(StreamEvent::ProgressDelta { text: text.clone() }));
                }
                InferenceOutputItem::ReasoningSummary { text } => {
                    events.push(Ok(StreamEvent::ReasoningSummaryDelta {
                        text: text.clone(),
                    }));
                }
                InferenceOutputItem::ToolCall(call) => {
                    events.push(Ok(StreamEvent::ToolCallDelta {
                        call_id: call.call_id.clone(),
                        arguments: call.arguments.clone(),
                    }));
                    events.push(Ok(StreamEvent::ToolCallCompleted(call.clone())));
                }
                // Neither a structured result nor a refusal has a meaningful
                // delta sequence; both arrive whole in the completion.
                InferenceOutputItem::StructuredOutput { .. }
                | InferenceOutputItem::Refusal { .. } => {}
            }
        }

        match trailing_error {
            // A stream that ends in an error rather than a completion is the
            // case provider abstraction turns on: partial output is not final.
            Some(error) => {
                let arrived = crate::contract::Arrived {
                    text: response.text(),
                    calls: response.tool_calls().into_iter().cloned().collect(),
                };
                events.push(Err(error.with_arrived(arrived.any())));
            }
            None => {
                events.push(Ok(StreamEvent::UsageUpdate(response.usage)));
                events.push(Ok(StreamEvent::Completed(Box::new(response))));
            }
        }

        // The stream is produced lazily and checks for cancellation between
        // events. Materialising it eagerly would make a cancelled stream
        // indistinguishable from a completed one, rule — partial output is not
        // treated as final — would be untestable.
        let cancelled = Arc::clone(&self.cancelled);
        let invocation_id = request.invocation_id;
        let mut remaining = events.into_iter();
        Ok(Box::pin(stream::poll_fn(move |_| {
            let stopped = cancelled
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&invocation_id);
            if stopped {
                return std::task::Poll::Ready(None);
            }
            std::task::Poll::Ready(remaining.next())
        })))
    }

    async fn cancel(&self, invocation_id: InvocationId) -> Result<(), ProviderError> {
        self.cancelled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(invocation_id);
        Ok(())
    }
}

fn chunk_text(text: &str, size: usize) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        current.push(ch);
        if current.chars().count() >= size {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
