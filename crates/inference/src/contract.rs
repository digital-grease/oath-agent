//! The provider-neutral request, stream, and response types.
//!
//! The internal inference protocol is defined by this project and MUST NOT
//! merely equal a vendor API. Nothing here is a rename of an OpenAI or
//! Anthropic field.
//!
//! The design keeps two concerns apart: [`ProviderAdapter`] owns API semantics,
//! while a model renderer owns how a particular model wants its prompt shaped.
//! Two models behind one provider API may need different renderers, so
//! rendering is not a method on the adapter.
//!
//! A [`SemanticContext`] is compiled from host state on every invocation.
//! Provider continuation state ([`oath_core::inference::ProviderStateRef`]) is
//! an optimization the request may carry and the response may return; losing it
//! costs a recompilation, not a session.

use std::pin::Pin;

use futures_core::Stream;
use serde::{Deserialize, Serialize};

use oath_core::ids::InvocationId;
use oath_core::inference::{FinishReason, ProviderStateRef, ReasoningIntensity, Usage};

// Compiled-context and model-constraint contracts live in `oath-core`, not here.
// The context compiler in `oath-cognition` produces the first and selects
// against the second, cognition no dependency edge to this crate. Re-exported so
// that callers of the inference contract still find the whole contract in one
// place.
pub use oath_core::context::{Attachment, SemanticContext, SemanticMessage};
pub use oath_core::inference::ModelConstraints;

/// A tool the model may call, as the *model* sees it.
///
/// This is the model-facing **projection** of the runtime tool descriptor, not
/// that type. Deliberately narrower: `id`, `namespace`, `required_capabilities`,
/// `risk_metadata`, `source`, and `version` stay host-side, because puts the
/// capability check before execution rather than on the provider path — a model
/// does not need to be told what authority a tool would require, and sending it
/// would put security metadata into a prompt where a model could reason about it.
///
/// `output_schema` is withheld for a different reason: nothing at constrains a
/// tool's result, so advertising a shape would be a promise the runtime cannot
/// yet keep.
///
/// The schema is provider-neutral JSON Schema; an adapter translates it into
/// whichever tool representation its provider offers (provider abstraction).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    /// The tool's name as the model will use it.
    pub name: String,
    /// What the tool does.
    pub description: String,
    /// JSON Schema for the tool's arguments.
    pub input_schema: serde_json::Value,
}

/// One invocation request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceRequest {
    /// The invocation this request belongs to.
    pub invocation_id: InvocationId,
    /// The compiled context.
    pub context: SemanticContext,
    /// Tools the model may call.
    pub tools: Vec<ToolDescriptor>,
    /// The reasoning effort requested for this invocation.
    pub reasoning: ReasoningIntensity,
    /// A schema the output must satisfy, when one is required.
    pub output_schema: Option<serde_json::Value>,
    /// Tokens the caller expects to need for output.
    pub max_output_tokens: Option<u64>,
    /// A continuation handle from a previous call on the same route.
    ///
    /// Optional by construction: correctness never depends on it.
    pub provider_state: Option<ProviderStateRef>,
    /// The bytes of each attachment the context names, resolved by the host
    /// before the call: the context names an image by its artifact, and an
    /// adapter, which reads no store, puts these bytes on the wire beside the
    /// tool's result that showed it. An attachment named with no content here
    /// is refused, never sent without its image. Never serialized: a request is
    /// not a record, and its images are the artifacts' own.
    #[serde(skip)]
    pub attachments: Vec<AttachmentContent>,
    /// Whether the call may connect only to this host's network, whatever
    /// its deployment's name resolves to now: what a denied
    /// `inference.routing.cloud` holds every call to, since the router
    /// chose a deployment last reached there and a name can resolve
    /// elsewhere. An adapter that connects nowhere ignores it.
    #[serde(default)]
    pub this_network_only: bool,
    /// Whether the model reasons unless it is told not to: a model whose
    /// route offers a level above `OFF`, as the host routes it
    /// ([`oath_core::inference::ModelConstraints::reasons`]). A request at
    /// `OFF` to one says none, where the API can, rather than leaving the
    /// model to its own default; to one that does not, it says nothing of
    /// reasoning, which such a model may not take. False by default, as a
    /// probe's checks other than its `reasoning.off` ones send it, and an
    /// adapter whose API has no default to leave ignores it.
    #[serde(default)]
    pub reasons_by_default: bool,
    /// Whether the caller keeps the reasoning an answer leaves, for its
    /// turn's next call: a turn's do, as no other caller does but the
    /// probe's check of it. An adapter whose API returns that state only
    /// when asked asks for it, where the request asks a level above `OFF`; one
    /// whose API has none ignores it.
    #[serde(default)]
    pub keeps_reasoning: bool,
    /// The reasoning earlier answers of the turn left, each sent with that
    /// answer's calls, to a deployment of the model that gave it alone.
    /// Optional by construction: a call without it is answered from the same
    /// context. Never serialized.
    #[serde(skip)]
    pub carried_reasoning: Vec<CarriedReasoning>,
}

impl InferenceRequest {
    /// A request with no tools, no schema, and no continuation state.
    #[must_use]
    pub fn new(
        invocation_id: InvocationId,
        context: SemanticContext,
        reasoning: ReasoningIntensity,
    ) -> Self {
        Self {
            invocation_id,
            context,
            tools: Vec::new(),
            reasoning,
            output_schema: None,
            max_output_tokens: None,
            provider_state: None,
            attachments: Vec::new(),
            this_network_only: false,
            reasons_by_default: false,
            keeps_reasoning: false,
            carried_reasoning: Vec::new(),
        }
    }

    /// Give the call `content`, the bytes of an attachment its context
    /// names.
    #[must_use]
    pub fn with_attachment(mut self, content: AttachmentContent) -> Self {
        self.attachments.push(content);
        self
    }

    /// The bytes of `attachment`, where the host gave them.
    #[must_use]
    pub fn content_of(&self, attachment: &Attachment) -> Option<&AttachmentContent> {
        self.attachments
            .iter()
            .find(|content| content.artifact_id == attachment.artifact_id)
    }

    /// How many images the context carries.
    #[must_use]
    pub fn image_count(&self) -> usize {
        self.context
            .messages
            .iter()
            .flat_map(|message| &message.attachments)
            .filter(|attachment| attachment.modality == oath_core::inference::Modality::Image)
            .count()
    }

    /// Whether its context carries an attachment that may go only to a
    /// model this host reaches at a loopback or a private address: an
    /// image classed `SENSITIVE` or `SECRET_ADJACENT`, which confines the
    /// call to this host's network as a denied `inference.routing.cloud`
    /// does.
    #[must_use]
    pub fn carries_what_stays_on_host(&self) -> bool {
        self.context
            .messages
            .iter()
            .flat_map(|message| &message.attachments)
            .any(Attachment::stays_on_host)
    }

    /// Offer `tools` to the model.
    #[must_use]
    pub fn with_tools(mut self, tools: Vec<ToolDescriptor>) -> Self {
        self.tools = tools;
        self
    }

    /// Require the output to satisfy `schema`.
    #[must_use]
    pub fn with_output_schema(mut self, schema: serde_json::Value) -> Self {
        self.output_schema = Some(schema);
        self
    }

    /// Connect only to this host's network, as a denied
    /// `inference.routing.cloud` requires, where `confined`.
    #[must_use]
    pub const fn within_this_network(mut self, confined: bool) -> Self {
        self.this_network_only = confined;
        self
    }

    /// Say whether the model reasons unless it is told not to
    /// ([`Self::reasons_by_default`]).
    #[must_use]
    pub const fn reasoning_by_default(mut self, reasons: bool) -> Self {
        self.reasons_by_default = reasons;
        self
    }

    /// Say whether the caller keeps the reasoning an answer leaves for its
    /// turn's next call ([`Self::keeps_reasoning`]).
    #[must_use]
    pub const fn keeping_reasoning(mut self, keeps: bool) -> Self {
        self.keeps_reasoning = keeps;
        self
    }

    /// Send `carried`, the reasoning an earlier answer of the turn left,
    /// with that answer's calls ([`Self::carried_reasoning`]).
    #[must_use]
    pub fn carrying(mut self, carried: CarriedReasoning) -> Self {
        self.carried_reasoning.push(carried);
        self
    }

    /// The reasoning carried for the turn's model call `response`, counted
    /// from 0 as [`oath_core::context::AnsweredCall::response`] counts it,
    /// sent or not ([`CarriedReasoning::fits`]).
    #[must_use]
    pub fn carried_for(&self, response: u32) -> Option<&CarriedReasoning> {
        self.carried_reasoning
            .iter()
            .find(|carried| carried.response == response)
    }
}

/// The reasoning one answer of a model left for its turn's next call:
/// opaque provider continuation state.
///
/// Reasoning continuation state may be cached as an optimization and is never
/// canonical, and private reasoning is not persisted by default. So this type
/// has no serialized form, and the request and the result that carry it skip it
/// when they are serialized: it lives in a turn's memory from its answer to the
/// turn's end, and a turn resumed from the record has none. Losing it costs the
/// model the reasoning it did, never a session.
///
/// Only an adapter makes one, of what its provider returned, and only an
/// adapter of the same deployment reads one. Cloned cheaply: a turn sends
/// each to every later call of the turn.
///
/// `Debug` is written by hand: it says how much, never what, so a log line
/// about a request or a result is no copy of a model's reasoning.
#[derive(Clone, PartialEq, Eq)]
pub struct ReasoningState(std::sync::Arc<ReasoningItems>);

/// What a [`ReasoningState`] holds.
#[derive(PartialEq, Eq)]
struct ReasoningItems {
    /// Each item as the provider gave it, with the position, among the
    /// answer's calls, of the call it came right before.
    items: Vec<(usize, serde_json::Value)>,
    /// The answer's calls, by their names on the wire, in order: the calls
    /// its items may be sent with.
    calls: Vec<String>,
    /// The reasoning tokens it holds: the provider's count for its answer,
    /// or an estimate where it gave none.
    tokens: u64,
    /// A digest of what preceded its answer when it was given, where its
    /// provider binds its reasoning to that: a renderer sends it only where
    /// what precedes its calls now is the same.
    bound: Option<u64>,
}

impl ReasoningState {
    /// The state of an answer whose calls are named `calls`, of `items`,
    /// each with the position of the call it came right before; `None`
    /// where there is no item, so that an answer without a call leaves
    /// none.
    #[must_use]
    pub(crate) fn new(
        items: Vec<(usize, serde_json::Value)>,
        calls: Vec<String>,
        tokens: u64,
    ) -> Option<Self> {
        Self::made(items, calls, tokens, None)
    }

    /// As [`Self::new`], bound to `bound`, a digest of what preceded its
    /// answer when it was given.
    #[must_use]
    pub(crate) fn bound(
        items: Vec<(usize, serde_json::Value)>,
        calls: Vec<String>,
        tokens: u64,
        bound: u64,
    ) -> Option<Self> {
        Self::made(items, calls, tokens, Some(bound))
    }

    fn made(
        items: Vec<(usize, serde_json::Value)>,
        calls: Vec<String>,
        tokens: u64,
        bound: Option<u64>,
    ) -> Option<Self> {
        (!items.is_empty()).then(|| {
            Self(std::sync::Arc::new(ReasoningItems {
                items,
                calls,
                tokens,
                bound,
            }))
        })
    }

    /// What it is bound to, where its provider binds it
    /// ([`Self::bound`]).
    pub(crate) fn binding(&self) -> Option<u64> {
        self.0.bound
    }

    /// The reasoning tokens it holds, as its provider counted them for the
    /// answer or, where it did not say, as its adapter estimates: what it
    /// takes of a call's window when it is sent.
    #[must_use]
    pub fn tokens(&self) -> u64 {
        self.0.tokens
    }

    /// How many items it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.items.len()
    }

    /// Whether it holds none, which a state never does.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.items.is_empty()
    }

    /// Where each of its answer's calls is among an answer's calls as the
    /// request carries them, named `calls` in that order: by the model's
    /// order, the index in `calls` of each, the m-th call of a name taken
    /// as the m-th of that name. `None` where they are not its answer's
    /// calls, every one, so it is sent with no other answer's.
    pub(crate) fn order(&self, calls: &[&str]) -> Option<Vec<usize>> {
        if calls.len() != self.0.calls.len() {
            return None;
        }
        let mut taken = vec![false; calls.len()];
        self.0
            .calls
            .iter()
            .map(|name| {
                let at = (0..calls.len()).find(|&at| !taken[at] && calls[at] == name)?;
                taken[at] = true;
                Some(at)
            })
            .collect()
    }

    /// Its items, in order.
    pub(crate) fn items(&self) -> impl Iterator<Item = &serde_json::Value> {
        self.0.items.iter().map(|(_, item)| item)
    }

    /// The items that came right before the answer's call at `position`,
    /// in order.
    pub(crate) fn before(&self, position: usize) -> impl Iterator<Item = &serde_json::Value> {
        self.0
            .items
            .iter()
            .filter(move |(at, _)| *at == position)
            .map(|(_, item)| item)
    }
}

impl std::fmt::Debug for ReasoningState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReasoningState")
            .field("items", &self.0.items.len())
            .field("calls", &self.0.calls.len())
            .field("tokens", &self.0.tokens)
            .finish()
    }
}

/// One answer's reasoning, carried into a later call of its turn
/// ([`InferenceRequest::carried_reasoning`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedReasoning {
    /// Which of the turn's model calls left it, counted from 0, as
    /// [`oath_core::context::AnsweredCall::response`] counts them: the
    /// answer whose calls it goes with.
    pub response: u32,
    /// What it left.
    pub state: ReasoningState,
    /// Whether it fits what the call leaves for carried reasoning, and so
    /// is sent. One that does not is still given, so that its answer's calls go
    /// in the order the model made them, as they went when the later answers'
    /// reasoning was given: a provider binding reasoning to what preceded it
    /// would otherwise see that changed (there).
    pub fits: bool,
}

impl CarriedReasoning {
    /// `state`, the reasoning the turn's model call `response` left, sent.
    #[must_use]
    pub const fn sent(response: u32, state: ReasoningState) -> Self {
        Self {
            response,
            state,
            fits: true,
        }
    }
}

/// What became of the reasoning a call carried
/// ([`InferenceResult::reasoning_carried`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasoningCarried {
    /// How many items were sent.
    pub sent: usize,
    /// The reason the provider gave for each it set aside, in its words, in
    /// the order sent: a provider keeps none it cannot use, as OpenAI's
    /// `input_transformations` says of each.
    pub withheld: Vec<String>,
    /// The turn's model calls, as [`CarriedReasoning::response`] counts
    /// them, whose reasoning its caller lets go of: what the provider set
    /// aside it sets aside again, and on a provider that chains an answer's
    /// reasoning to the one before, as Anthropic does, every earlier
    /// answer's with it, so that what follows stays valid.
    pub let_go: Vec<u32>,
}

impl ReasoningCarried {
    /// How much was carried and how much set aside, as an invocation's
    /// record holds it: the counts alone, never the reasons' words, which are
    /// the provider's; `None` where nothing was sent.
    #[must_use]
    pub fn counts(&self) -> Option<oath_core::inference::ReasoningCarriedCounts> {
        oath_core::inference::ReasoningCarriedCounts::new(self.sent, self.withheld.len())
    }
}

/// Why an answer whose reasoning its request kept left none
/// ([`InferenceResult::reasoning_unkept`]), so a person reading a probe sees
/// which: what the answer's reasoning was, never anything of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningUnkept {
    /// The answer held no reasoning at all. `counted` is what its provider
    /// counted of the answer's reasoning tokens, where it said: none
    /// counted, its model reasoned none, as a model asked to reason may for
    /// a call that needs no thought; some counted, it reasoned and gave none
    /// of its reasoning back.
    Absent {
        /// The provider's count of the answer's reasoning tokens.
        counted: Option<u64>,
    },
    /// Its reasoning came without the encrypted form it is carried in.
    Unencrypted,
    /// Its reasoning was not right before one of its calls: it led to text,
    /// or to nothing.
    NotBeforeACall,
    /// Its server refused reasoning state, so none was asked for.
    Refused,
}

impl ReasoningUnkept {
    /// Whether nothing says the answer's model reasoned: it held no
    /// reasoning, and its provider counted no reasoning tokens or said
    /// nothing of them.
    #[must_use]
    pub fn unreasoned(self) -> bool {
        matches!(self, Self::Absent { counted } if counted.is_none_or(|n| n == 0))
    }
}

impl std::fmt::Display for ReasoningUnkept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent { counted: None } => f.write_str("the answer held no reasoning"),
            Self::Absent { counted: Some(0) } => {
                f.write_str("the answer held no reasoning, and its provider counted none")
            }
            Self::Absent { counted: Some(n) } => write!(
                f,
                "the answer held no reasoning, though its provider counted {n} reasoning {}",
                if *n == 1 { "token" } else { "tokens" }
            ),
            Self::Unencrypted => f.write_str("its reasoning came without its encrypted form"),
            Self::NotBeforeACall => f.write_str("its reasoning was not right before a call"),
            Self::Refused => f.write_str("its server refused reasoning state"),
        }
    }
}

/// The bytes of an attachment a context names, which the host read and
/// checked before the call.
///
/// `Debug` is written by hand: it says how many bytes, never what they are,
/// so a log line about a request is not a copy of its image.
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentContent {
    /// The artifact the context names.
    pub artifact_id: oath_core::ids::ArtifactId,
    /// Its media type, as its bytes are (`oath_core::image::inspect`).
    pub media_type: String,
    /// Its bytes.
    pub bytes: std::sync::Arc<[u8]>,
}

impl std::fmt::Debug for AttachmentContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentContent")
            .field("artifact_id", &self.artifact_id)
            .field("media_type", &self.media_type)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// A tool call the model asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// The provider's identifier for this call, used to match the result back.
    pub call_id: String,
    /// Which tool.
    pub name: String,
    /// The arguments, as the model produced them.
    pub arguments: String,
}

/// One normalized item of model output.
///
/// This is the **provider** vocabulary and nothing more. Harness-semantic items
/// — `DirectToolCall`, `PythonExecutionRequest`, `AgentDelegationRequest`,
/// `TaskStateProposal`, `MemoryProposal` — are not provider output: the agent
/// loop derives them by interpreting a [`ToolCall`]'s tool name. No provider
/// knows what a memory proposal means, and routing harness actions through named
/// tool calls keeps them on the capability path them to share.
///
/// And provider abstraction: private chain-of-thought is **not** part of the
/// durable contract. A provider-visible reasoning *summary* may appear as an
/// ordinary output item under trace policy; the runtime never requires one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum InferenceOutputItem {
    /// Text intended for the user or the loop.
    AssistantText {
        /// The text.
        text: String,
    },
    /// A request to run a tool.
    ToolCall(ToolCall),
    /// A provider-visible summary of the model's reasoning.
    ReasoningSummary {
        /// The summary.
        text: String,
    },
    /// Output constrained to the request's schema.
    StructuredOutput {
        /// The parsed value.
        value: serde_json::Value,
    },
    /// The model declined, mid-response, on safety or policy grounds.
    ///
    /// Distinct from [`crate::error::ErrorClass::SafetyRefusal`], which is a
    /// *call* that failed: a provider may decline within a response it still
    /// returns. Neither is an availability failure.
    Refusal {
        /// What the model said about declining, where it said anything.
        message: String,
    },
}

/// A completed invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceResult {
    /// The invocation this answers.
    pub invocation_id: InvocationId,
    /// The normalized output.
    pub items: Vec<InferenceOutputItem>,
    /// Why generation stopped.
    pub finish_reason: FinishReason,
    /// Token and cost accounting.
    pub usage: Usage,
    /// The provider's own request identifier, for support and diagnostics.
    /// Never read to reconstruct state.
    pub provider_request_id: Option<String>,
    /// The provider's own response identifier, likewise.
    pub provider_response_id: Option<String>,
    /// A continuation handle for a subsequent call on the same route.
    pub provider_state: Option<ProviderStateRef>,
    /// Where the call's connection went: `LOCAL`, `LAN` or `CLOUD`, read
    /// from the address it reached. None for a call that connected nowhere, as
    /// the scripted model's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reached: Option<oath_core::inference::PolicyTag>,
    /// The reasoning this answer left for its turn's next call, where the
    /// request kept it ([`InferenceRequest::keeps_reasoning`]) and the
    /// provider gave any that led to one of its calls. Never serialized.
    #[serde(skip)]
    pub reasoning_state: Option<ReasoningState>,
    /// What became of the reasoning the request carried; nothing where none
    /// was sent, a call its adapter sent again without it included.
    #[serde(skip)]
    pub reasoning_carried: Option<ReasoningCarried>,
    /// Why the answer left no reasoning state where its request kept it;
    /// nothing where it left some or was not asked to.
    #[serde(skip)]
    pub reasoning_unkept: Option<ReasoningUnkept>,
}

impl InferenceResult {
    /// The concatenated text output.
    #[must_use]
    pub fn text(&self) -> String {
        self.items
            .iter()
            .filter_map(|item| match item {
                InferenceOutputItem::AssistantText { text } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    /// The tool calls the model requested.
    #[must_use]
    pub fn tool_calls(&self) -> Vec<&ToolCall> {
        self.items
            .iter()
            .filter_map(|item| match item {
                InferenceOutputItem::ToolCall(call) => Some(call),
                _ => None,
            })
            .collect()
    }
}

/// One event from a streaming invocation.
///
/// Provider abstraction this list, what it means: deltas are transient live
/// events, and only the completion is durable. Provider-specific chunk shapes
/// never reach the agent loop or a frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum StreamEvent {
    /// A fragment of text output.
    TextDelta {
        /// The fragment.
        text: String,
    },
    /// A fragment of a tool call's arguments.
    ToolCallDelta {
        /// Which call.
        call_id: String,
        /// The fragment.
        arguments: String,
    },
    /// A tool call is fully formed.
    ToolCallCompleted(ToolCall),
    /// A fragment of a provider-visible reasoning summary.
    ReasoningSummaryDelta {
        /// The fragment.
        text: String,
    },
    /// Updated token accounting.
    UsageUpdate(Usage),
    /// The invocation finished. Always the last event of a successful stream.
    Completed(Box<InferenceResult>),
}

/// A stream of [`StreamEvent`]s.
pub type InferenceStream =
    Pin<Box<dyn Stream<Item = Result<StreamEvent, crate::error::ProviderError>> + Send>>;

/// The boundary a provider implementation sits behind.
///
/// Deliberately narrow. Routing policy, retry policy, and credential resolution
/// are **not** here: puts routing in deterministic policy, provider abstraction
/// retry out of adapters, credentials in the broker so a session worker never
/// needs a provider key.
#[async_trait::async_trait]
pub trait ProviderAdapter: Send + Sync + std::fmt::Debug {
    /// A stable name for this adapter, recorded on route decisions.
    fn name(&self) -> &str;

    /// The provider kind it speaks, which policy settings name. Declared by the
    /// adapter rather than read from its name, so an adapter cannot fall
    /// outside the policy that names its kind.
    fn provider_kind(&self) -> oath_core::inference::ProviderKind;

    /// What the model behind this adapter can do.
    fn constraints(&self) -> ModelConstraints;

    /// Estimate the tokens `request` will consume.
    ///
    /// Tokenizer differences matter to the context compiler, so this is the
    /// adapter's job rather than a shared guess.
    ///
    /// # Errors
    ///
    /// Returns a [`ProviderError`](crate::error::ProviderError) if the request
    /// cannot be measured.
    fn estimate_input_tokens(
        &self,
        request: &InferenceRequest,
    ) -> Result<u64, crate::error::ProviderError>;

    /// Estimate the tokens one piece of text will consume.
    ///
    /// The context compiler selects fragment by fragment, so it needs a cost per
    /// fragment rather than a cost for a whole request.
    /// The design says the estimator comes from the selected route, which is
    /// only possible if an adapter can be asked about a single string.
    ///
    /// Infallible on purpose: a compiler that cannot price a fragment has no
    /// useful way to proceed, and an adapter that does not know its tokenizer
    /// should return its best approximation rather than refuse — the budget
    /// already reserves headroom for exactly that uncertainty.
    fn estimate_text_tokens(&self, text: &str) -> u64;

    /// Estimate the tokens one attachment will consume: an image shown
    /// beside a tool's result. By default
    /// [`oath_core::image::ESTIMATED_IMAGE_TOKENS`], **Provisional** as that
    /// constant says; an adapter that knows how its provider counts an image
    /// may say better.
    fn estimate_attachment_tokens(&self, attachment: &Attachment) -> u64 {
        let _ = attachment;
        oath_core::image::ESTIMATED_IMAGE_TOKENS
    }

    /// Whether this route can natively constrain its output to `schema`.
    ///
    /// A question about the schema as well as the deployment: a provider that
    /// constrains output in general may not support every Draft 2020-12
    /// keyword. The default is the deployment's general claim; an adapter whose
    /// provider supports only part of the dialect narrows it.
    fn natively_represents(&self, _schema: &serde_json::Value) -> bool {
        self.constraints().supports_structured_output
    }

    /// Run `request` to completion.
    ///
    /// # Errors
    ///
    /// Returns a normalized [`ProviderError`](crate::error::ProviderError).
    async fn invoke(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceResult, crate::error::ProviderError>;

    /// Run `request`, emitting events as they arrive.
    ///
    /// # Errors
    ///
    /// Returns a normalized [`ProviderError`](crate::error::ProviderError) if
    /// the stream cannot be opened. Failures mid-stream arrive as `Err` items.
    async fn stream(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceStream, crate::error::ProviderError>;

    /// Ask the provider to stop an in-flight invocation.
    ///
    /// Best-effort. After a cancel the invocation is marked cancelled and
    /// partial output is **not** treated as final.
    ///
    /// # Errors
    ///
    /// Returns a normalized [`ProviderError`](crate::error::ProviderError).
    async fn cancel(&self, invocation_id: InvocationId) -> Result<(), crate::error::ProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::ids::ContextManifestId;
    use oath_core::inference::Modality;

    #[test]
    fn a_request_carries_no_provider_state_by_default() {
        // Continuation state is an optimization a caller opts into, never
        // something the contract assumes.
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), Vec::new()),
            ReasoningIntensity::Medium,
        );
        assert!(request.provider_state.is_none());
    }

    #[test]
    fn unsupported_reasoning_levels_are_visible_rather_than_approximated() {
        // Adapters map only to supported provider semantics.
        let constraints = ModelConstraints {
            context_limit: 128_000,
            output_limit: 8_000,
            supported_modalities: vec![Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::Medium],
            supports_tools: true,
            supports_structured_output: false,
            image_long_edge: None,
        };
        assert!(constraints.supports_reasoning(ReasoningIntensity::Medium));
        assert!(!constraints.supports_reasoning(ReasoningIntensity::Max));
    }

    #[test]
    fn the_contract_names_no_vendor() {
        // The internal API belongs to the harness. A cheap guard against a
        // vendor field name creeping into the wire form.
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), Vec::new()),
            ReasoningIntensity::Low,
        );
        let json = serde_json::to_string(&request).unwrap().to_lowercase();
        for vendor in [
            "openai",
            "anthropic",
            "gemini",
            "chat_completions",
            "system_prompt",
        ] {
            assert!(!json.contains(vendor), "the contract leaked {vendor:?}");
        }
    }
}
