//! The first live provider adapter: the Anthropic Messages API.
//!
//! It is the first code that sends workspace content off the host. Three rules
//! follow from that, and each is enforced here rather than trusted upstream:
//!
//! * **The deployment is the host's.** The model, endpoint, limits and
//!   reasoning levels arrive in an [`AnthropicDeployment`] the operator
//!   configured. Nothing here assumes a model or a capability, and nothing a
//!   workspace contains can name one.
//! * **The credential is resolved per call and goes nowhere but the header.**
//!   The adapter holds a [`CredentialBinding`] and a resolver, never the
//!   material. A binding that cannot be resolved is an `AUTHENTICATION` error,
//!   and no request is sent.
//! * **TLS, always.** The transport refuses plain HTTP to anything but a
//!   loopback address ([`crate::http::check_url`]).
//!
//! # Rendering
//!
//! Only `SYSTEM_POLICY` and `AGENT_CONTRACT` are system content. Every other
//! fragment goes into one user message, in the compiled order, wrapped in an
//! element naming its semantic role, so project text, memory, tool output and
//! the transcript never gain system standing. The wrapping organizes the
//! message for the model; it is not the security boundary, which is that
//! nothing else reaches the system field.
//!
//! The context is recompiled for every invocation, and the turn's
//! own calls follow the user message as the API's `tool_use` and
//! `tool_result` pairs, with thinking on as off: the API takes an answer's
//! calls without its thinking. A server that refused such pairs with thinking
//! on is sent each result headed by its call in the user message instead.
//!
//! # Thinking carried through a turn
//!
//! Where a request keeps it and asks a level above `OFF`, each `thinking` and
//! `redacted_thinking` block an answer wrote before one of its calls is the
//! result's opaque [`ReasoningState`], verbatim, with the call it came before,
//! and a later call of the turn sends it back right before that call, to the
//! same deployment alone and only where the answer's calls are sent whole. The
//! host keeps it in memory for the turn and never stores it; a call without it
//! is answered from the same context.
//!
//! A block's signature binds what preceded it, and a turn's user message is
//! compiled again for each call: its working text and its task's state may
//! change it. So a state is bound to a digest of its request's prefix
//! (`Prefix`), and an answer's thinking is sent only where what precedes
//! its calls is the same, never for an answer before one whose thinking is
//! stale, which leaves the rest valid. For a change the digest does not
//! see, a request carrying thinking asks, under the beta
//! [`THINKING_BINDING_BETA`], that a block whose prefix changed be dropped
//! rather than refused; what the provider dropped, its `input_transformations`,
//! is the result's [`ReasoningCarried`]. A server that refuses a call for its
//! thinking or its pairs is sent it again without either, and once that is
//! answered the adapter sends neither again.
//!
//! # Images
//!
//! An image `artifact.view` shows the model is an `image` content block of the
//! user message, a base64 source with its media type, right after the text of
//! the result that showed it, to a deployment that declares `IMAGE`; one that
//! does not is refused it, and routing never sends it one. An image past its
//! model's native long edge, where the model declares one, is scaled to it
//! before it is sent ([`crate::scale`]).
//!
//! # The prompt cache
//!
//! Two blocks are marked `cache_control` of type `ephemeral`, two of the four
//! breakpoints the API allows: the system prompt's last block, or the last
//! tool's where no system prompt is sent, and the block the stable fragments
//! end in, which the shared renderer's split puts at the front of the user
//! message. A request of more than [`MANY_IMAGES`] images sends none past
//! [`MANY_IMAGES_SIDE`] pixels a side: each past it is scaled to it, or
//! withheld where it cannot be scaled.
//!
//! # What is not here yet
//!
//! Documents.
//!
//! # Streaming
//!
//! ([`ProviderAdapter::stream`]) the answer is read as the Messages API streams
//! it: text and a tool call's input as they arrive, and at `message_stop` the
//! message rebuilt from its blocks and read by the same code as a whole answer,
//! so a streamed answer and an invoked one are the same result. Thinking is
//! never streamed as text, as it is not shown; its blocks are rebuilt from
//! their deltas, so one its request keeps is kept as the model wrote it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use oath_core::ids::InvocationId;
use oath_core::inference::{FinishReason, ModelConstraints, ReasoningIntensity, Usage};
use serde_json::{Value, json};

use crate::contract::{
    CarriedReasoning, InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream,
    ProviderAdapter, ReasoningCarried, ReasoningState, ReasoningUnkept, StreamEvent, ToolCall,
};
use crate::credential::{Access, CredentialBinding, CredentialResolver, Secret, TokenSource};
use crate::error::{ErrorClass, ProviderError};
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::wire::{
    Images, Pair, Pairing, Part, Rendered, answers, bounded, measured, reach, reached_through,
    refused_as_asked, split, tool_names, transport_error,
};

/// A call's arguments as a `tool_use` block's `input`, which the API takes
/// as an object alone: the arguments the model sent where they are one, and
/// an empty object where they are not, its result saying why the call
/// failed.
fn tool_input(arguments: &str) -> Value {
    match serde_json::from_str::<Value>(arguments) {
        Ok(object @ Value::Object(_)) => object,
        _ => Value::Object(serde_json::Map::new()),
    }
}

/// The Messages API endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://api.anthropic.com/v1/messages";

/// The API version every request declares.
pub const API_VERSION: &str = "2023-06-01";

/// The beta a request carrying thinking is sent under, so that it may say
/// what becomes of a block whose prefix changed and is told which blocks
/// were dropped.
///
/// **Provisional**: a beta, read 2026-11-26 from Anthropic's documentation
/// of preserved thinking. A server that refuses it refuses the call, which
/// is then sent again without the thinking it carried and any after it,
/// so a beta that changes or ends costs a turn its carried thinking,
/// never a call.
pub const THINKING_BINDING_BETA: &str = "thinking-binding-controls-2026-08-01";

/// What a request carrying thinking asks of a block whose prefix changed:
/// that it be dropped, and every block after it, and the call answered,
/// rather than the call refused.
const DROP_BLOCK: &str = "drop_block";

/// What the refusal of thinking turned off as `disabled` says where its
/// model turns thinking off as `between_tools`.
///
/// **Provisional**: read from Claude Sonnet 5.5's refusal, `To turn thinking
/// off on this model, send "thinking": {"type": "between_tools"} instead of
/// {"type": "disabled"}.`, as Anthropic's migration guide quotes it. A refusal
/// worded otherwise is classed as any other invalid request, and the model is
/// found without `OFF`, as before.
const BETWEEN_TOOLS_NAMED: &str = "\"between_tools\"";

/// Whether `error` is the refusal of `disabled` that names `between_tools`
/// as its model's way to turn thinking off, as [`error_from`] classes it.
fn names_its_off(error: &ProviderError) -> bool {
    error.class == ErrorClass::UnsupportedParameter
}

/// A call's body, rendered, and what it says of thinking carried.
struct Rendering {
    body: Value,
    /// The rendered tool names, back to the catalogue's.
    names: HashMap<String, String>,
    /// Whether the answer's thinking is kept for the turn's next call.
    keep: bool,
    /// How many thinking blocks of earlier answers it carries.
    carried: usize,
    /// Whether it sends the turn's calls as pairs with thinking on.
    paired: bool,
    /// What its answer's thinking is bound to: the digest of its prefix as
    /// sent ([`Prefix`]).
    bound: u64,
    /// Where each answer whose thinking the request carries, sent or not,
    /// has its assistant message, and which of the turn's model calls it
    /// was: what a drop the provider reports is read against.
    placed: Vec<(usize, u32)>,
    /// Whether its request keeps reasoning and its server refused the
    /// state, so it carries none.
    refused: bool,
    /// Whether it turns thinking off as `disabled`: what a server that
    /// turns it off as `between_tools` refuses, saying so, and the call is
    /// then sent again so.
    disabled: bool,
}

/// How a request turns thinking off: `disabled`, the Messages API's own, or
/// `between_tools`, which a model that refuses `disabled` may name as its way
/// instead, Claude Sonnet 5.5 the first. Under `between_tools` the model does
/// no thinking before it answers, and the short notes it writes between its
/// calls come back as thinking blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Off {
    Disabled,
    BetweenTools,
}

impl Rendering {
    /// Whether it carries thinking, and so goes under
    /// [`THINKING_BINDING_BETA`].
    const fn carrying(&self) -> bool {
        self.carried > 0
    }

    /// Whether it carries thinking or sends pairs with thinking on: what a
    /// server that takes neither may refuse it for, and it is then sent
    /// again without either.
    const fn uses_state(&self) -> bool {
        self.carried > 0 || self.paired
    }
}

/// What the reading of an answer keeps of its thinking, and what the call
/// carried of earlier answers'.
#[derive(Debug, Clone)]
struct Kept {
    keep: bool,
    carried: usize,
    bound: u64,
    placed: Vec<(usize, u32)>,
    refused: bool,
}

impl From<&Rendering> for Kept {
    fn from(rendering: &Rendering) -> Self {
        Self {
            keep: rendering.keep,
            carried: rendering.carried,
            bound: rendering.bound,
            placed: rendering.placed.clone(),
            refused: rendering.refused,
        }
    }
}

/// One answer's calls as a request renders them, before its thinking is
/// placed among them.
struct Answer<'q> {
    /// The thinking the turn kept of it, and its calls' order as the model
    /// made them, where the request carries it, sent or not.
    carrying: Option<(&'q CarriedReasoning, Vec<usize>)>,
    /// Whether that thinking goes: it fits the call, and what precedes its
    /// calls is what preceded them when it was given.
    current: bool,
    /// Its `tool_use` blocks, in order.
    uses: Vec<Value>,
    /// The user message of what each returned.
    results: Value,
}

/// What a thinking block's signature binds, as Anthropic documents it: the
/// system prompt, the set of tools and every message before the block,
/// earlier thinking blocks and cache marks not among it. A digest the host
/// keeps in memory for the turn, never a copy: what an answer's thinking was
/// given after, and at each later call what precedes its calls now, so a block
/// whose prefix changed is left out rather than sent to be refused.
///
/// **Provisional** in what it reads: stricter than the provider's check in
/// any doubt, since a block left out costs its reasoning alone, while one
/// sent stale is dropped with every block after it.
struct Prefix(std::hash::DefaultHasher);

impl Prefix {
    /// The prefix of `system`, the system prompt as sent, and `tools`, as a
    /// set.
    fn new(system: &str, tools: &[Value]) -> Self {
        use std::hash::Hasher as _;
        let mut hasher = std::hash::DefaultHasher::new();
        hasher.write(system.as_bytes());
        hasher.write_u8(0xff);
        let mut tools: Vec<String> = tools
            .iter()
            .map(|tool| unmarked(tool).to_string())
            .collect();
        tools.sort_unstable();
        for tool in tools {
            hasher.write(tool.as_bytes());
            hasher.write_u8(0xfe);
        }
        Self(hasher)
    }

    /// The prefix followed by `message`, as sent.
    fn add(&mut self, message: &Value) {
        use std::hash::Hasher as _;
        self.0.write(unmarked(message).to_string().as_bytes());
        self.0.write_u8(0xfd);
    }

    /// Its digest.
    fn digest(&self) -> u64 {
        use std::hash::Hasher as _;
        self.0.finish()
    }
}

/// `value` as a block's prefix reads it: without its cache marks or the
/// thinking blocks it holds, which the API does not count.
fn unmarked(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| *key != "cache_control")
                .map(|(key, value)| (key.clone(), unmarked(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .filter(|item| item["type"] != "thinking" && item["type"] != "redacted_thinking")
                .map(unmarked)
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The thinking the turn kept of the answer whose calls are `answer`, sent
/// or not, and where each of the answer's calls is among them in the order
/// the model made them, where the request carries that answer's and its
/// calls here are the calls it made, every one.
fn carried_with<'q>(
    request: &'q InferenceRequest,
    answer: &[Pair],
) -> Option<(&'q CarriedReasoning, Vec<usize>)> {
    let names: Vec<&str> = answer.iter().map(|pair| pair.name.as_str()).collect();
    let carried = request.carried_for(answer.first()?.response)?;
    carried.state.order(&names).map(|order| (carried, order))
}

/// The most images a request may carry before each is held to
/// [`MANY_IMAGES_SIDE`].
///
/// **Provisional**: the provider's own number, from
/// `https://platform.claude.com/docs/en/build-with-claude/vision`, read
/// 2026-11-11: past twenty image blocks in one request, every image of it,
/// those resent from earlier turns included, is held to a stricter bound.
/// The host's own bounds on an image are `oath_core::image`'s and are
/// unchanged.
pub const MANY_IMAGES: usize = 20;

/// The longest side an image of a request past [`MANY_IMAGES`] is sent at,
/// in pixels: one past it is scaled to it.
///
/// **Provisional**: the provider's advice as read 2026-11-11 from
/// `https://platform.claude.com/docs/en/build-with-claude/vision`, that no
/// side pass 3,000 pixels. The page gives no number for the limit itself,
/// whose error "states the current limit in pixels", so the provider may
/// change it; this is the side it advises.
pub const MANY_IMAGES_SIDE: u32 = 3_000;

/// How long one call may take, when the deployment names no limit.
///
/// **Provisional.** A long answer at a high effort level can take minutes; ten
/// bounds a hung connection without cutting off an ordinary one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// One configured Anthropic deployment, as the operator declared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnthropicDeployment {
    /// The model name the API is asked for. Never a default of this crate's.
    pub model: String,
    /// The Messages endpoint.
    pub endpoint: String,
    /// What the operator declares the model can do (a claim until the provider
    /// contract suite proves it).
    pub constraints: ModelConstraints,
    /// The credential the deployment uses.
    pub binding: CredentialBinding,
    /// How long one call may take.
    pub timeout: Duration,
}

/// The Anthropic adapter.
///
/// `Debug` is written by hand: it shows the deployment and nothing of the
/// resolver, so no implementation of a credential source can leak material
/// through a log line about the adapter.
pub struct AnthropicAdapter {
    deployment: AnthropicDeployment,
    access: Access,
    transport: Arc<dyn HttpTransport>,
    inflight: Arc<Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>>,
    bounds: crate::sse::StreamBounds,
    /// Whether its server refused a call for the thinking it carried, so it
    /// carries none for the rest of its life.
    refuses_state: AtomicBool,
    /// Whether its server refused thinking turned off as `disabled`, naming
    /// `between_tools`, and answered that: it turns thinking off so for the
    /// rest of its life.
    off_between_tools: AtomicBool,
}

impl std::fmt::Debug for AnthropicAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnthropicAdapter")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl AnthropicAdapter {
    /// An adapter for `deployment`, resolving its credential through
    /// `resolver` and sending through `transport`.
    #[must_use]
    pub fn new(
        deployment: AnthropicDeployment,
        resolver: Arc<dyn CredentialResolver>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self::reached_by(deployment, Access::Key(resolver), transport)
    }

    /// An adapter for `deployment` with no key: `tokens` gives the access each
    /// call sends, as a bearer, and is told when the API refuses it.
    #[must_use]
    pub fn on_tokens(
        deployment: AnthropicDeployment,
        tokens: Arc<dyn TokenSource>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self::reached_by(deployment, Access::Tokens(tokens), transport)
    }

    fn reached_by(
        deployment: AnthropicDeployment,
        access: Access,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            deployment,
            access,
            transport,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            bounds: crate::sse::StreamBounds::default(),
            refuses_state: AtomicBool::new(false),
            off_between_tools: AtomicBool::new(false),
        }
    }

    /// The same adapter, its streams held to `bounds` rather than
    /// [`crate::sse::StreamBounds::default`]: a deployment's
    /// `first_event_seconds` and `stall_seconds`.
    #[must_use]
    pub const fn with_stream_bounds(mut self, bounds: crate::sse::StreamBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The deployment it serves.
    #[must_use]
    pub const fn deployment(&self) -> &AnthropicDeployment {
        &self.deployment
    }

    /// The request body for `request`, and the map from rendered tool names
    /// back to the catalogue's.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorClass::UnsupportedParameter`] for what this deployment
    /// cannot carry: attachments, a reasoning level it does not map, or a
    /// schema it cannot constrain to; and [`ErrorClass::InvalidToolSchema`]
    /// for tool names that cannot be rendered distinctly.
    pub fn render(
        &self,
        request: &InferenceRequest,
    ) -> Result<(Value, HashMap<String, String>), ProviderError> {
        // Prepared on the calling thread: a caller of this is not on the
        // async executor, where the adapter's own calls prepare off it.
        let prepared = crate::scale::prepare_here(request, self.image_target(request));
        self.render_with(
            request,
            Images::Sent(&prepared),
            self.stateful(),
            self.off(),
        )
        .map(|rendering| (rendering.body, rendering.names))
    }

    /// Whether this adapter sends pairs with thinking on, and keeps and
    /// carries thinking where a request asks: unless its server refused them
    /// once.
    fn stateful(&self) -> bool {
        !self.refuses_state.load(Ordering::Relaxed)
    }

    /// Where a call sent again without the thinking it carried was
    /// answered, that thinking was what its server refused: none is carried
    /// again.
    fn refused_state<T>(&self, answered: &Result<T, ProviderError>) {
        if answered.is_ok() {
            self.refuses_state.store(true, Ordering::Relaxed);
        }
    }

    /// How this adapter turns thinking off: `between_tools` once its server
    /// took that in place of `disabled`, and `disabled` until then.
    fn off(&self) -> Off {
        if self.off_between_tools.load(Ordering::Relaxed) {
            Off::BetweenTools
        } else {
            Off::Disabled
        }
    }

    /// Where a call refused for `disabled` was answered sent again with
    /// `between_tools`, that is how its server turns thinking off, and every
    /// later call turns it off so.
    fn turned_off_between_tools<T>(&self, answered: &Result<T, ProviderError>) {
        if answered.is_ok() {
            self.off_between_tools.store(true, Ordering::Relaxed);
        }
    }

    /// What `request`'s images are scaled to: the model's native edge, and
    /// past [`MANY_IMAGES`] images [`MANY_IMAGES_SIDE`], counting every
    /// image block the request carries, resent ones included, as the
    /// provider counts.
    fn image_target(&self, request: &InferenceRequest) -> crate::scale::Target {
        crate::scale::target_for(
            &self.deployment.constraints,
            (request.image_count() > MANY_IMAGES).then_some(MANY_IMAGES_SIDE),
        )
    }

    /// As [`Self::render`], its images written as their call prepared them
    /// or, to be measured, left empty, and its pairs and thinking as its
    /// server takes them: `stateful` unless the server refused them once,
    /// or the call is sent again without them, and thinking turned off as `off`
    /// says. A request it cannot render is never sent.
    fn render_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        stateful: bool,
        off: Off,
    ) -> Result<Rendering, ProviderError> {
        self.rendered_with(request, images, stateful, off)
            .map_err(ProviderError::not_sent)
    }

    /// [`Self::render_with`]'s rendering, its failures not yet marked.
    fn rendered_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        stateful: bool,
        off: Off,
    ) -> Result<Rendering, ProviderError> {
        let constraints = &self.deployment.constraints;
        // A turn's calls go as the API's own `tool_use` and `tool_result`
        // pairs, with thinking on as off: the API takes an answer's calls
        // without its thinking, as Anthropic's own recovery from a refused
        // block strips every one and keeps the calls. A server that refused
        // them so is sent each result headed by its call in the user message
        // instead.
        let thinks = request.reasoning != ReasoningIntensity::Off;
        let pairing = if thinks && !stateful {
            Pairing::Text
        } else {
            Pairing::Native
        };
        let carry = stateful && thinks && request.keeps_reasoning;
        let Rendered {
            system,
            user,
            stable_end,
            pairs,
        } = split(request, constraints, images, pairing)?;
        let (mut tools, names) = render_tools(request)?;
        let max_tokens = request
            .max_output_tokens
            .unwrap_or(constraints.output_limit)
            .min(constraints.output_limit);
        let system = system.join("\n\n");
        // What a block's signature binds, as the API reads it: the system
        // prompt, the tools and every message before it.
        let mut prefix = Prefix::new(&system, &tools);

        // An image is a content block of the user message after the text
        // of the result that showed it, as the Messages API documents an
        // image: a base64 source with its media type. The stable fragments'
        // text is a block of its own, marked for the provider's cache. Past
        // [`MANY_IMAGES`] images each was scaled to [`MANY_IMAGES_SIDE`] where
        // it was past it, or withheld where it could not be.
        let mut content: Vec<Value> = Vec::new();
        for (index, part) in user.into_iter().enumerate() {
            let at = stable_end.filter(|end| end.part == index).map(|end| end.at);
            match part {
                Part::Text(text) => match at {
                    Some(Some(cut)) if cut < text.len() => {
                        let (stable, rest) = text.split_at(cut);
                        content.push(cached(json!({ "type": "text", "text": stable })));
                        content.push(json!({ "type": "text", "text": rest }));
                    }
                    Some(_) => content.push(cached(json!({ "type": "text", "text": text }))),
                    None => content.push(json!({ "type": "text", "text": text })),
                },
                Part::Image { media_type, data } => {
                    let block = json!({
                        "type": "image",
                        "source": { "type": "base64", "media_type": media_type, "data": data },
                    });
                    content.push(if at.is_some() { cached(block) } else { block });
                }
            }
        }
        let mut messages = vec![json!({ "role": "user", "content": content })];
        prefix.add(&messages[0]);
        // Each answer's calls as an assistant message of `tool_use` blocks,
        // then a user message of what each returned, its images within its
        // `tool_result` as the API documents them, `is_error` where it
        // failed.
        //
        // With thinking on, before each call the thinking that led to it,
        // as the model wrote it, where the turn kept that answer's and the
        // answer's calls here are the calls it made, every one, each
        // answer's calls then sent in the order the model made them: opaque
        // state the host holds in memory for the turn alone. An answer's
        // thinking is sent only where it fits the call and what precedes its
        // calls is what preceded them when it was given, and never with an
        // earlier answer's that is not: the API refuses a block whose prefix
        // changed, and drops every block after one, so a stale block left out,
        // and every one before it, leaves the rest valid. An answer whose
        // thinking is carried has its calls in the model's order, its thinking
        // sent or not, so a later answer's prefix does not turn on it.
        // Measured, a block counts by its bytes, as the state counts itself,
        // and every one that fits is counted, so the estimate errs high.
        let mut rendered: Vec<Answer<'_>> = Vec::new();
        for answer in answers(&pairs) {
            let carrying = carry.then(|| carried_with(request, answer)).flatten();
            let order: Vec<usize> = carrying
                .as_ref()
                .map_or_else(|| (0..answer.len()).collect(), |(_, order)| order.clone());
            let current = carrying.as_ref().is_some_and(|(carried, _)| {
                carried.fits
                    && (matches!(images, Images::Measured)
                        || carried
                            .state
                            .binding()
                            .is_none_or(|bound| bound == prefix.digest()))
            });
            let uses: Vec<Value> = order
                .iter()
                .map(|&at| {
                    let pair = &answer[at];
                    json!({
                        "type": "tool_use",
                        "id": pair.call_id,
                        "name": pair.name,
                        "input": tool_input(&pair.arguments),
                    })
                })
                .collect();
            let results: Vec<Value> = order
                .iter()
                .map(|&at| &answer[at])
                .map(|pair| {
                    let mut content = vec![json!({ "type": "text", "text": pair.output })];
                    content.extend(pair.images.iter().filter_map(|image| match image {
                        Part::Image { media_type, data } => Some(json!({
                            "type": "image",
                            "source": { "type": "base64", "media_type": media_type, "data": data },
                        })),
                        Part::Text(_) => None,
                    }));
                    let mut result = json!({
                        "type": "tool_result",
                        "tool_use_id": pair.call_id,
                        "content": content,
                    });
                    if pair.failed {
                        result["is_error"] = Value::Bool(true);
                    }
                    result
                })
                .collect();
            let results = json!({ "role": "user", "content": results });
            prefix.add(&json!({ "role": "assistant", "content": uses }));
            prefix.add(&results);
            rendered.push(Answer {
                carrying,
                current,
                uses,
                results,
            });
        }
        // The first answer whose thinking may go: after the last whose kept
        // thinking does not, stale or left out for room.
        let from = rendered
            .iter()
            .rposition(|answer| answer.carrying.is_some() && !answer.current)
            .map_or(0, |stale| stale + 1);
        let mut carried = 0;
        let mut placed = Vec::new();
        for (
            at,
            Answer {
                carrying,
                current,
                uses,
                results,
            },
        ) in rendered.into_iter().enumerate()
        {
            if let Some((kept, _)) = &carrying {
                placed.push((messages.len(), kept.response));
            }
            let content: Vec<Value> = match carrying.filter(|_| current && at >= from) {
                Some((kept, _)) => {
                    carried += kept.state.len();
                    uses.into_iter()
                        .enumerate()
                        .flat_map(|(position, used)| {
                            kept.state
                                .before(position)
                                .cloned()
                                .chain(std::iter::once(used))
                        })
                        .collect()
                }
                None => uses,
            };
            messages.push(json!({ "role": "assistant", "content": content }));
            messages.push(results);
        }
        let mut body = json!({
            "model": self.deployment.model,
            "max_tokens": max_tokens,
            "messages": messages,
        });
        // The system prompt and the tools are the prefix that changes least, so
        // its last block is the first breakpoint; the Messages API reads the
        // tools before the system.
        if !system.is_empty() {
            body["system"] = json!([cached(json!({
                "type": "text",
                "text": system,
            }))]);
        } else if let Some(last) = tools.last_mut() {
            *last = cached(last.take());
        }
        if !tools.is_empty() {
            body["tools"] = Value::Array(tools);
        }

        let mut output_config = serde_json::Map::new();
        // A provider-native control, never an instruction. Each level above
        // `OFF` is the effort of its name with adaptive thinking, which a model
        // reasons under only where it is asked for. `OFF` is thinking turned
        // off for a model that reasons unless told not to, as `disabled`, or as
        // `between_tools` where its server refused `disabled` naming that,
        // with no effort, so the model's own default, and no other
        // field, which `between_tools` refuses. A model that always reasons
        // refuses both, and the probe then records `OFF` absent; to a request
        // that says nothing of reasoning it sends no setting, so a probe's
        // other checks are answered by such a model too.
        let effort = match request.reasoning {
            ReasoningIntensity::Off if !request.reasons_by_default => Some(None),
            ReasoningIntensity::Off => None,
            ReasoningIntensity::Low => Some(Some("low")),
            ReasoningIntensity::Medium => Some(Some("medium")),
            ReasoningIntensity::High => Some(Some("high")),
            ReasoningIntensity::Xhigh => Some(Some("xhigh")),
            ReasoningIntensity::Max => Some(Some("max")),
            other => {
                // An unsupported level is not silently mapped to a nearby one.
                // The deployment should not have advertised it.
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    format!("reasoning level {other:?} has no mapping for this provider"),
                ));
            }
        };
        match effort {
            None => {
                body["thinking"] = match off {
                    Off::Disabled => json!({ "type": "disabled" }),
                    Off::BetweenTools => json!({ "type": "between_tools" }),
                };
            }
            Some(None) => {}
            Some(Some(effort)) => {
                let mut thinking = json!({ "type": "adaptive" });
                // A carried block whose prefix changed in a way the host did
                // not see is dropped, with every block after it, rather than
                // the call refused.
                if carried > 0 {
                    thinking["block_binding"] = json!({ "prefix_mismatch_behavior": DROP_BLOCK });
                }
                body["thinking"] = thinking;
                output_config.insert("effort".into(), json!(effort));
            }
        }
        if let Some(schema) = &request.output_schema {
            if !self.natively_represents(schema) {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "the output schema uses a feature this provider cannot constrain to",
                ));
            }
            output_config.insert(
                "format".into(),
                json!({ "type": "json_schema", "schema": schema }),
            );
        }
        if !output_config.is_empty() {
            body["output_config"] = Value::Object(output_config);
        }
        Ok(Rendering {
            body,
            names,
            keep: carry,
            carried,
            paired: thinks && !pairs.is_empty(),
            bound: prefix.digest(),
            placed,
            // A request keeping reasoning is rendered without it only once
            // its server refused it.
            refused: request.keeps_reasoning && thinks && !stateful,
            disabled: effort.is_none() && off == Off::Disabled,
        })
    }

    /// The credential a call sends; a call without one is never sent.
    async fn credential(&self) -> Result<Secret, ProviderError> {
        self.access.credential(&self.deployment.binding).await
    }

    /// The headers of a call that sends `secret`, a key in the API's own
    /// header and renewed access as a bearer, never both, under
    /// [`THINKING_BINDING_BETA`] where it carries thinking.
    fn headers(
        &self,
        secret: &Secret,
        carrying: bool,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, ProviderError> {
        let (name, value) = match &self.access {
            Access::Key(_) => (
                HeaderName::from_static("x-api-key"),
                HeaderValue::from_str(secret.expose_to_send()),
            ),
            Access::Tokens(_) => (
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", secret.expose_to_send())),
            ),
        };
        let mut value = value.map_err(|_| {
            ProviderError::new(
                ErrorClass::Authentication,
                format!(
                    "credential binding {} holds material that is not a valid header value",
                    self.deployment.binding.name
                ),
            )
            .not_sent()
        })?;
        // Kept out of any debug rendering of the request, and out of HPACK's
        // dynamic table on HTTP/2.
        value.set_sensitive(true);
        let mut headers = vec![
            (name, value),
            (
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(API_VERSION),
            ),
            (
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ];
        if carrying {
            headers.push((
                HeaderName::from_static("anthropic-beta"),
                HeaderValue::from_static(THINKING_BINDING_BETA),
            ));
        }
        Ok(headers)
    }

    async fn send(&self, request: &InferenceRequest) -> Result<InferenceResult, ProviderError> {
        let prepared =
            crate::scale::prepare_off_executor(request, self.image_target(request)).await?;
        let (stateful, off) = (self.stateful(), self.off());
        let rendering = self.render_with(request, Images::Sent(&prepared), stateful, off)?;
        let (disabled, uses_state) = (rendering.disabled, rendering.uses_state());
        if !disabled && !uses_state {
            return self.post(request, rendering).await;
        }
        match self.post(request, rendering).await {
            Err(error) if disabled && names_its_off(&error) => {
                let between = self.render_with(
                    request,
                    Images::Sent(&prepared),
                    stateful,
                    Off::BetweenTools,
                )?;
                let answered = self.post(request, between).await;
                self.turned_off_between_tools(&answered);
                answered
            }
            Err(error) if uses_state && refused_as_asked(&error) => {
                let bare = self.render_with(request, Images::Sent(&prepared), false, off)?;
                let answered = self.post(request, bare).await;
                self.refused_state(&answered);
                answered
            }
            answered => answered,
        }
    }

    /// Send `rendering`, `request`'s body, unstreamed.
    async fn post(
        &self,
        request: &InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceResult, ProviderError> {
        let kept = Kept::from(&rendering);
        let carrying = rendering.carrying();
        let Rendering {
            body: rendered,
            names,
            ..
        } = rendering;
        // Resolved after rendering, so a request this deployment cannot carry
        // never reads the credential at all.
        let mut secret = self.credential().await?;
        let mut body = serde_json::to_vec(&rendered).map_err(|e| {
            ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
        })?;
        let sent = Sent::of(&rendered, body.len());
        // Sent once more, with other access, where the API refuses the first's.
        let mut spare = self.access.renews().then(|| body.clone());
        let response = loop {
            let response = self
                .transport
                .post(
                    &self.deployment.endpoint,
                    self.headers(&secret, carrying)?,
                    std::mem::take(&mut body),
                    self.deployment.timeout,
                    reach(Reach::Anywhere, request),
                )
                .await
                .map_err(transport_error)?;
            let other = self
                .access
                .instead_of(
                    &self.deployment.binding,
                    &secret,
                    response.status,
                    spare.is_some(),
                )
                .await?;
            let (Some(other), Some(again)) = (other, spare.take()) else {
                break response;
            };
            (secret, body) = (other, again);
        };
        reached_through(
            &response,
            normalize(
                request,
                &response,
                &names,
                request.output_schema.is_some(),
                sent,
                &kept,
            ),
        )
    }

    /// Open `rendering`, `request`'s body, as a stream.
    async fn open(
        &self,
        request: InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceStream, ProviderError> {
        let kept = Kept::from(&rendering);
        let carrying = rendering.carrying();
        let Rendering {
            body: mut rendered,
            names,
            ..
        } = rendering;
        rendered["stream"] = Value::Bool(true);
        let mut secret = self.credential().await?;
        let mut body = serde_json::to_vec(&rendered).map_err(|e| {
            ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
        })?;
        let sent = Sent::of(&rendered, body.len());
        // As `post`'s: once more, with other access.
        let mut spare = self.access.renews().then(|| body.clone());
        let mut response = loop {
            let response = self
                .transport
                .post_streaming(
                    &self.deployment.endpoint,
                    self.headers(&secret, carrying)?,
                    std::mem::take(&mut body),
                    self.deployment.timeout,
                    reach(Reach::Anywhere, &request),
                )
                .await
                .map_err(transport_error)?;
            let other = self
                .access
                .instead_of(
                    &self.deployment.binding,
                    &secret,
                    response.status,
                    spare.is_some(),
                )
                .await?;
            let (Some(other), Some(again)) = (other, spare.take()) else {
                break response;
            };
            (secret, body) = (other, again);
        };
        let reached = response.peer.map(|peer| crate::http::place_of(peer.ip()));
        let request_id = response.header("request-id").map(str::to_owned);
        if response.status != 200 {
            // An error status, which no provider bills, though its body is
            // lost.
            let whole = response
                .collect()
                .await
                .map_err(|e| transport_error(e).reported())?;
            return Err(error_from(&whole, request_id, Some(sent)).with_reached(reached));
        }
        let schema_requested = request.output_schema.is_some();
        if !crate::sse::is_event_stream(&mut response).await {
            let whole = response.collect().await.map_err(transport_error)?;
            return reached_through(
                &whole,
                normalize(&request, &whole, &names, schema_requested, sent, &kept),
            )
            .map(crate::sse::answered);
        }
        let invocation_id = request.invocation_id;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(invocation_id, stop);
        let inflight = Arc::clone(&self.inflight);
        Ok(crate::sse::drive(
            response,
            MessagesStream {
                request,
                names,
                schema_requested,
                request_id,
                id: None,
                usage: serde_json::Map::new(),
                blocks: Vec::new(),
                stop_reason: None,
                kept,
                transformations: None,
            },
            self.deployment.timeout,
            self.bounds,
            stopped,
            Box::new(move || {
                inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&invocation_id);
            }),
            reached,
        ))
    }
}

/// `block`, marked as a prompt cache breakpoint: `ephemeral`, the Messages
/// API's one type.
fn cached(mut block: Value) -> Value {
    block["cache_control"] = json!({ "type": "ephemeral" });
    block
}

/// The provider's tool definitions, under the names its API accepts
/// ([`crate::wire::tool_names`]), and the map back to catalogue names.
fn render_tools(
    request: &InferenceRequest,
) -> Result<(Vec<Value>, HashMap<String, String>), ProviderError> {
    let (tools, names) = tool_names(request)?;
    let tools = tools
        .into_iter()
        .map(|(rendered, tool)| {
            json!({
                "name": rendered,
                "description": tool.description,
                "input_schema": tool.input_schema,
            })
        })
        .collect();
    Ok((tools, names))
}

/// Whether `schema` uses only what the provider can constrain output to.
///
/// From the provider's documentation: no recursion or `$ref`, no numeric or
/// string-length bounds, and every object closed with `additionalProperties:
/// false`. A schema outside that is not refused; it is routed as one this
/// deployment cannot natively represent.
pub(crate) fn constrainable(schema: &Value) -> bool {
    const UNSUPPORTED: &[&str] = &[
        "$ref",
        "$dynamicRef",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minLength",
        "maxLength",
    ];
    let map = match schema {
        Value::Object(map) => map,
        // `true` and `false` are schemas in their own right.
        Value::Bool(_) => return true,
        _ => return false,
    };
    if UNSUPPORTED.iter().any(|k| map.contains_key(*k)) {
        return false;
    }
    let is_object = map.get("type").is_some_and(|t| {
        t == "object"
            || t.as_array()
                .is_some_and(|a| a.iter().any(|v| v == "object"))
    }) || map.contains_key("properties");
    if is_object && map.get("additionalProperties") != Some(&Value::Bool(false)) {
        return false;
    }
    // Only keywords that hold subschemas are walked. A property's *name* is
    // not a keyword, and `const`, `enum`, `default` and `examples` hold data,
    // so a property called `minimum` or a default containing `"$ref"` says
    // nothing about what the provider can constrain to.
    map.iter().all(|(keyword, value)| match keyword.as_str() {
        "properties" | "$defs" | "definitions" | "patternProperties" | "dependentSchemas" => value
            .as_object()
            .is_some_and(|members| members.values().all(constrainable)),
        "items"
        | "additionalProperties"
        | "not"
        | "if"
        | "then"
        | "else"
        | "contains"
        | "propertyNames"
        | "unevaluatedItems"
        | "unevaluatedProperties" => constrainable(value),
        "prefixItems" | "anyOf" | "oneOf" | "allOf" => value
            .as_array()
            .is_some_and(|members| members.iter().all(constrainable)),
        _ => true,
    })
}

/// What a request carried, in bytes, and of them its images': what a refusal of
/// its size is told in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sent {
    bytes: usize,
    images: usize,
    image_bytes: usize,
}

impl Sent {
    /// What `body`, rendered, carries once serialized as `bytes`.
    fn of(body: &Value, bytes: usize) -> Self {
        let blocks = body["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|message| message["content"].as_array())
            .flatten()
            .filter(|block| block["type"] == "image");
        let (images, image_bytes) = blocks.fold((0, 0), |(count, total), block| {
            (
                count + 1,
                total + block["source"]["data"].as_str().map_or(0, str::len),
            )
        });
        Self {
            bytes,
            images,
            image_bytes,
        }
    }

    /// The words for a request the provider refused for its size.
    fn too_large(self) -> String {
        format!(
            "the request's {} bytes passed the provider's limit; {} of them were {} image{}",
            self.bytes,
            self.image_bytes,
            self.images,
            if self.images == 1 { "" } else { "s" }
        )
    }
}

/// Turn a response into a normalized result or a normalized error, `sent` what
/// the request carried.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    names: &HashMap<String, String>,
    schema_requested: bool,
    sent: Sent,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("request-id").map(str::to_owned);
    if response.status != 200 {
        return Err(error_from(response, request_id, Some(sent)));
    }
    let body: Value = serde_json::from_slice(&response.body)
        .map_err(|e| crate::error::not_json(response, request_id.as_deref(), &e))?;
    normalize_body(request, &body, names, schema_requested, request_id, kept)
}

/// A 200 response's message, whole or rebuilt from its stream.
fn normalize_body(
    request: &InferenceRequest,
    body: &Value,
    names: &HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    // Read first: a 200 response this adapter refuses was still billed, and
    // the refusal carries what it cost, the whole of it, since the message
    // arrived whole.
    let usage_body = &body["usage"];
    let usage = Usage {
        input_tokens: usage_body["input_tokens"].as_u64().unwrap_or(0),
        output_tokens: usage_body["output_tokens"].as_u64().unwrap_or(0),
        reasoning_tokens: None,
        cached_input_tokens: usage_body["cache_read_input_tokens"].as_u64(),
        cache_write_tokens: usage_body["cache_creation_input_tokens"].as_u64(),
        cost_micros: None,
        provider_reported: true,
        cost_source: None,
    };
    normalize_answer(
        request,
        body,
        names,
        schema_requested,
        request_id,
        usage,
        kept,
    )
    .map_err(|error| error.with_usage(usage).reported())
}

/// An error type the Messages API names, as a class, where its status does
/// not say: a streamed error arrives after a `200`.
fn class_of_kind(kind: &str) -> ErrorClass {
    match kind {
        "overloaded_error" => ErrorClass::Overloaded,
        "rate_limit_error" => ErrorClass::RateLimit,
        "api_error" => ErrorClass::ProviderInternal,
        "authentication_error" => ErrorClass::Authentication,
        "permission_error" | "billing_error" => ErrorClass::Authorization,
        // The model or endpoint is the deployment's, not the request's.
        "not_found_error" => ErrorClass::NotFound,
        "invalid_request_error" | "request_too_large" => ErrorClass::InvalidRequest,
        "timeout_error" => ErrorClass::Timeout,
        _ => ErrorClass::Unknown,
    }
}

/// A content block as its stream builds it.
enum Block {
    Text(String),
    Tool {
        id: String,
        name: String,
        input: String,
    },
    /// A `thinking` or `redacted_thinking` block as it started, its
    /// thinking and its signature added as they stream, so one its request
    /// keeps is kept as the model wrote it.
    Thinking(Value),
}

/// Written by hand: a thinking block says how much, never what, so a log
/// line about a stream is no copy of a model's reasoning.
impl std::fmt::Debug for Block {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(text) => f.debug_tuple("Text").field(text).finish(),
            Self::Tool { id, name, input } => f
                .debug_struct("Tool")
                .field("id", id)
                .field("name", name)
                .field("input", input)
                .finish(),
            Self::Thinking(block) => f
                .debug_struct("Thinking")
                .field("bytes", &block.to_string().len())
                .finish(),
        }
    }
}

/// `piece`, a streamed fragment, added to `block`'s `field`.
fn extend(block: &mut Value, field: &str, piece: &Value) {
    let piece = piece.as_str().unwrap_or_default();
    match block.get_mut(field) {
        Some(Value::String(text)) => text.push_str(piece),
        _ => block[field] = Value::String(piece.to_owned()),
    }
}

/// The Messages API's stream, rebuilt into its message (module docs).
#[derive(Debug)]
struct MessagesStream {
    request: InferenceRequest,
    names: HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    id: Option<String>,
    usage: serde_json::Map<String, Value>,
    blocks: Vec<Block>,
    stop_reason: Option<String>,
    /// What it keeps of the answer's thinking, and carried of earlier
    /// answers'.
    kept: Kept,
    /// What the provider did to the request's input, as `message_start`
    /// says it, or a later `message_delta` again.
    transformations: Option<Value>,
}

impl MessagesStream {
    fn usage_now(&self) -> Usage {
        let read = |key: &str| self.usage.get(key).and_then(Value::as_u64);
        Usage {
            input_tokens: read("input_tokens").unwrap_or(0),
            output_tokens: read("output_tokens").unwrap_or(0),
            reasoning_tokens: None,
            cached_input_tokens: read("cache_read_input_tokens"),
            cache_write_tokens: read("cache_creation_input_tokens"),
            cost_micros: None,
            provider_reported: true,
            cost_source: None,
        }
    }

    fn merge_usage(&mut self, usage: &Value) {
        if let Some(usage) = usage.as_object() {
            for (key, value) in usage {
                if !value.is_null() {
                    self.usage.insert(key.clone(), value.clone());
                }
            }
        }
    }

    fn message(&self) -> Value {
        let content: Vec<Value> = self
            .blocks
            .iter()
            .map(|block| match block {
                Block::Text(text) => json!({ "type": "text", "text": text }),
                // The input as streamed, read by the code that reads a
                // whole answer's: never guessed at here, so input cut off
                // or never sent stays as it came.
                Block::Tool { id, name, input } => json!({
                    "type": "tool_use",
                    "id": id,
                    "name": name,
                    STREAMED_INPUT: input,
                }),
                Block::Thinking(block) => block.clone(),
            })
            .collect();
        let mut message = json!({
            "id": self.id,
            "content": content,
            "stop_reason": self.stop_reason,
            "usage": Value::Object(self.usage.clone()),
        });
        if let Some(transformations) = &self.transformations {
            message["input_transformations"] = transformations.clone();
        }
        message
    }
}

impl crate::sse::Assembler for MessagesStream {
    fn usage_so_far(&self) -> Option<Usage> {
        (!self.usage.is_empty()).then(|| self.usage_now())
    }

    fn event(
        &mut self,
        event: crate::sse::SseEvent,
    ) -> Result<crate::sse::Assembled, ProviderError> {
        let mut out = crate::sse::Assembled::default();
        let data: Value = serde_json::from_str(&event.data).map_err(|_| {
            ProviderError::new(ErrorClass::Unknown, "a streamed event that is not JSON")
        })?;
        let kind = event
            .event
            .as_deref()
            .or_else(|| data["type"].as_str())
            .unwrap_or_default()
            .to_owned();
        match kind.as_str() {
            "message_start" => {
                self.id = data["message"]["id"].as_str().map(str::to_owned);
                self.merge_usage(&data["message"]["usage"]);
                self.transformations = data["message"].get("input_transformations").cloned();
            }
            "content_block_start" => {
                let block = &data["content_block"];
                self.blocks
                    .push(match block["type"].as_str().unwrap_or_default() {
                        "text" => {
                            Block::Text(block["text"].as_str().unwrap_or_default().to_owned())
                        }
                        "tool_use" => Block::Tool {
                            id: block["id"].as_str().unwrap_or_default().to_owned(),
                            name: block["name"].as_str().unwrap_or_default().to_owned(),
                            input: String::new(),
                        },
                        "thinking" | "redacted_thinking" => Block::Thinking(block.clone()),
                        other => {
                            return Err(ProviderError::new(
                                ErrorClass::Unknown,
                                format!("unexpected content block {other:?}"),
                            ));
                        }
                    });
            }
            "content_block_delta" => {
                let delta = &data["delta"];
                let index = data["index"]
                    .as_u64()
                    .and_then(|i| usize::try_from(i).ok())
                    .filter(|i| *i < self.blocks.len())
                    .unwrap_or_else(|| self.blocks.len().saturating_sub(1));
                match (self.blocks.get_mut(index), delta["type"].as_str()) {
                    (Some(Block::Text(text)), Some("text_delta")) => {
                        let piece = delta["text"].as_str().unwrap_or_default();
                        text.push_str(piece);
                        out.events.push(StreamEvent::TextDelta {
                            text: piece.to_owned(),
                        });
                    }
                    (Some(Block::Tool { id, input, .. }), Some("input_json_delta")) => {
                        let piece = delta["partial_json"].as_str().unwrap_or_default();
                        input.push_str(piece);
                        out.events.push(StreamEvent::ToolCallDelta {
                            call_id: id.clone(),
                            arguments: piece.to_owned(),
                        });
                    }
                    // Thinking and its signature are rebuilt, never streamed
                    // as text: they are not shown.
                    (Some(Block::Thinking(block)), Some("thinking_delta")) => {
                        extend(block, "thinking", &delta["thinking"]);
                    }
                    (Some(Block::Thinking(block)), Some("signature_delta")) => {
                        extend(block, "signature", &delta["signature"]);
                    }
                    _ => {}
                }
            }
            "content_block_stop" => {
                let index = data["index"].as_u64().and_then(|i| usize::try_from(i).ok());
                if let Some(Block::Tool { id, name, input }) =
                    index.and_then(|i| self.blocks.get(i))
                    && let Some(catalogued) = self.names.get(name)
                {
                    out.events.push(StreamEvent::ToolCallCompleted(ToolCall {
                        call_id: id.clone(),
                        name: catalogued.clone(),
                        arguments: serde_json::from_str::<Value>(if input.is_empty() {
                            "{}"
                        } else {
                            input
                        })
                        .map_or_else(|_| input.clone(), |v| v.to_string()),
                    }));
                }
            }
            "message_delta" => {
                if let Some(reason) = data["delta"]["stop_reason"].as_str() {
                    self.stop_reason = Some(reason.to_owned());
                }
                // Said again where a server-side fallback answered mid-stream.
                if let Some(transformations) = data
                    .get("input_transformations")
                    .or_else(|| data["delta"].get("input_transformations"))
                {
                    self.transformations = Some(transformations.clone());
                }
                self.merge_usage(&data["usage"]);
                out.events.push(StreamEvent::UsageUpdate(self.usage_now()));
            }
            "message_stop" => {
                out.done = Some(normalize_body(
                    &self.request,
                    &self.message(),
                    &self.names,
                    self.schema_requested,
                    self.request_id.clone(),
                    &self.kept,
                )?);
            }
            "error" => {
                let kind = data["error"]["type"].as_str().unwrap_or_default();
                let message = bounded(data["error"]["message"].as_str().unwrap_or_default());
                let mut error = ProviderError::new(class_of_kind(kind), message);
                if !kind.is_empty() {
                    error = error.with_provider_code(kind);
                }
                return Err(error.with_usage(self.usage_now()));
            }
            // `ping`, and an event type added later, carry nothing an answer
            // needs.
            _ => {}
        }
        Ok(out)
    }

    fn ended(self) -> Result<InferenceResult, ProviderError> {
        Err(crate::sse::cut_short().with_usage(self.usage_now()))
    }
}

/// Where a streamed tool block's input is handed to [`normalize_answer`]:
/// its text as it streamed, which a whole answer never carries, so the
/// two are told apart.
const STREAMED_INPUT: &str = "oath_streamed_input";

/// The answer of a 200 response, once its usage has been read.
fn normalize_answer(
    request: &InferenceRequest,
    body: &Value,
    names: &HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    usage: Usage,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    let stop_reason = body["stop_reason"].as_str().unwrap_or_default();
    let finish_reason = match stop_reason {
        "end_turn" | "stop_sequence" => FinishReason::Stop,
        "max_tokens" => FinishReason::Length,
        "tool_use" => FinishReason::ToolCall,
        "refusal" => FinishReason::Refusal,
        // The provider ran out of window before it ran out of tokens: the loop
        // compacts and tries again, rather than accepting a cut-off answer. The
        // tokens it spent are still billed, and what it counted of the prompt
        // corrects the host's estimate.
        "model_context_window_exceeded" => {
            let prompt = usage.input_tokens
                + usage.cached_input_tokens.unwrap_or(0)
                + usage.cache_write_tokens.unwrap_or(0);
            return Err(ProviderError::new(
                ErrorClass::ContextOverflow,
                "the provider stopped at the model's context window",
            )
            .with_reported_input_tokens(prompt)
            .with_usage(usage));
        }
        // A server-tool loop paused. No server tool is ever offered, so this
        // is a response the request could not have asked for.
        "pause_turn" => {
            return Err(ProviderError::new(
                ErrorClass::Unknown,
                "the provider paused a server-tool loop, and none was offered",
            ));
        }
        _ => FinishReason::Unknown,
    };

    let mut texts: Vec<String> = Vec::new();
    let mut calls: Vec<ToolCall> = Vec::new();
    // The thinking kept, each block with the position of the call it came
    // before, and the blocks not yet followed by one. Text between does not
    // part a block from its call: the answer's text is not sent back in its
    // pair, and a block's own prefix is what came before it.
    let mut reasoning: Vec<(usize, Value)> = Vec::new();
    let mut pending: Vec<Value> = Vec::new();
    // What the answer's thinking was, where none of it is kept, for the
    // reason the result gives.
    let (mut reasoned, mut signed) = (false, false);
    for block in body["content"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let kind = block["type"].as_str().unwrap_or_default();
        match kind {
            "text" => texts.push(block["text"].as_str().unwrap_or_default().to_owned()),
            "tool_use" => {
                let rendered = block["name"].as_str().unwrap_or_default();
                let Some(name) = names.get(rendered) else {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!("the model called {rendered:?}, which was not offered"),
                    ));
                };
                // A streamed input is kept as it came, `{}` standing only for
                // the empty input of a call the provider finished; a whole
                // answer's is the provider's own object, and one it left out is
                // never guessed at.
                let finished = matches!(finish_reason, FinishReason::Stop | FinishReason::ToolCall);
                let arguments = match (block[STREAMED_INPUT].as_str(), &block["input"]) {
                    (Some(input), _) if finished && input.trim().is_empty() => "{}".to_owned(),
                    (Some(input), _) => input.to_owned(),
                    (None, Value::Null) => String::new(),
                    (None, input) => input.to_string(),
                };
                let position = calls.len();
                reasoning.extend(pending.drain(..).map(|block| (position, block)));
                calls.push(ToolCall {
                    call_id: block["id"].as_str().unwrap_or_default().to_owned(),
                    name: name.clone(),
                    arguments,
                });
            }
            // Private reasoning is not persisted and never becomes an output
            // item. A block is kept, signed, where the request keeps it, as
            // opaque state for the turn's next call alone: a `thinking` block's
            // signature, or a redacted one's data, is the form the provider
            // reads it back in.
            "thinking" | "redacted_thinking" => {
                reasoned = true;
                let seal = if kind == "thinking" {
                    "signature"
                } else {
                    "data"
                };
                let sealed = block[seal]
                    .as_str()
                    .is_some_and(|sealed| !sealed.is_empty());
                signed |= sealed;
                if kept.keep && sealed {
                    pending.push(block.clone());
                }
            }
            other => {
                return Err(ProviderError::new(
                    ErrorClass::Unknown,
                    format!("unexpected content block {other:?}"),
                ));
            }
        }
    }

    // Its size is its blocks' bytes as text is estimated: the Messages API
    // counts an answer's thinking within its output, not apart.
    let tokens = reasoning
        .iter()
        .map(|(_, block)| (block.to_string().len() as u64).div_ceil(3))
        .sum();
    let reasoning_state = ReasoningState::bound(
        reasoning,
        calls
            .iter()
            .filter_map(|call| crate::wire::wire_name(&call.name))
            .collect(),
        tokens,
        kept.bound,
    );
    let reasoning_unkept = if kept.refused {
        Some(ReasoningUnkept::Refused)
    } else {
        (kept.keep && reasoning_state.is_none()).then_some(if !reasoned {
            ReasoningUnkept::Absent { counted: None }
        } else if !signed {
            ReasoningUnkept::Unencrypted
        } else {
            ReasoningUnkept::NotBeforeACall
        })
    };
    let reasoning_carried = (kept.carried > 0).then(|| ReasoningCarried {
        sent: kept.carried,
        withheld: dropped(body),
        let_go: let_go(body, &kept.placed),
    });

    let mut items: Vec<InferenceOutputItem> = Vec::new();
    let text = texts.join("");
    let answering = finish_reason != FinishReason::ToolCall && calls.is_empty();
    if schema_requested && answering && finish_reason == FinishReason::Stop {
        // The provider returns a constrained value as text. A value that does
        // not parse is not re-parsed or repaired here: it stays text, and the
        // loop records the missing value (no silent downgrade).
        match serde_json::from_str::<Value>(text.trim()) {
            Ok(value) => items.push(InferenceOutputItem::StructuredOutput { value }),
            Err(_) => items.push(InferenceOutputItem::AssistantText { text }),
        }
    } else if !text.is_empty() {
        items.push(InferenceOutputItem::AssistantText { text });
    }
    items.extend(calls.into_iter().map(InferenceOutputItem::ToolCall));
    if finish_reason == FinishReason::Refusal {
        items.push(InferenceOutputItem::Refusal {
            message: "the model declined to continue".to_owned(),
        });
    }

    Ok(InferenceResult {
        invocation_id: request.invocation_id,
        items,
        finish_reason,
        usage,
        provider_request_id: request_id,
        provider_response_id: body["id"].as_str().map(str::to_owned),
        provider_state: None,
        reasoning_state,
        reasoning_carried,
        reasoning_unkept,
        reached: None,
    })
}

/// The turn's model calls whose thinking its caller lets go of, where the
/// provider dropped any it was sent: every carried answer up to the one
/// holding the first block dropped, `placed` saying where each answer is.
/// The API drops a block it cannot use again at every call, and every block
/// after it with it, while a leading run's removal leaves the rest valid. Where
/// a drop's place cannot be read, every answer carried.
fn let_go(body: &Value, placed: &[(usize, u32)]) -> Vec<u32> {
    let places: Option<Vec<usize>> = body["input_transformations"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|change| change["type"] == "thinking_dropped")
        .map(|change| {
            change["path"]
                .as_str()
                .and_then(|path| path.strip_prefix("messages."))
                .and_then(|path| path.split('.').next())
                .and_then(|at| at.parse::<usize>().ok())
        })
        .collect();
    match places {
        Some(places) if places.is_empty() => Vec::new(),
        Some(places) => {
            let first = places.into_iter().min().unwrap_or(usize::MAX);
            placed
                .iter()
                .filter(|(at, _)| *at <= first)
                .map(|(_, response)| *response)
                .collect()
        }
        None => placed.iter().map(|(_, response)| *response).collect(),
    }
}

/// Why the provider dropped each thinking block it was sent, in its words:
/// each of its `input_transformations` of type `thinking_dropped`, with its
/// reason. An entry of another type says nothing of a block dropped and is
/// passed over, as the API asks of one a reader does not know.
fn dropped(body: &Value) -> Vec<String> {
    body["input_transformations"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|change| change["type"] == "thinking_dropped")
        .map(|change| bounded(change["reason"].as_str().unwrap_or("unsaid")))
        .collect()
}

/// The prompt's tokens as an overflow's message counts them, `prompt is too
/// long: 250000 tokens > 200000 maximum`: the first number after the colon.
/// Nothing for a message that does not say.
fn counted_prompt(message: &str) -> Option<u64> {
    let (_, after) = message.split_once("prompt is too long:")?;
    let digits: String = after
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// A non-200 response, normalized, `sent` what the request carried, for a
/// refusal of its size.
fn error_from(
    response: &HttpResponse,
    request_id: Option<String>,
    sent: Option<Sent>,
) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let kind = body["error"]["type"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mut message = bounded(body["error"]["message"].as_str().unwrap_or_default());
    // Out of memory and an output cap are read in the words, before the status
    // says anything.
    let by_words = crate::error::class_by_words(response.status, &message);
    if let Some((_, said)) = by_words {
        message = format!("{said}: {message}");
    }
    // A `401` with no error of the provider's was likelier refused on the way
    // than by the provider.
    if response.status == 401 && kind.is_empty() && message.is_empty() {
        message = crate::error::REFUSED_WITHOUT_ANSWER.to_owned();
    }
    // A request too large is said in its bytes, and how many were images, which
    // most of a large request's are.
    if response.status == 413
        && let Some(sent) = sent
    {
        let said = sent.too_large();
        message = if message.is_empty() {
            said
        } else {
            format!("{said}: {message}")
        };
    }
    let class = match (response.status, kind.as_str()) {
        _ if by_words.is_some() => by_words.map_or(ErrorClass::Unknown, |(class, _)| class),
        // An oversized prompt is reported as an ordinary invalid request; the
        // message is the only thing that says it was the window, and the loop
        // needs to know.
        (400, _)
            if message.contains("prompt is too long")
                || message.contains("exceed context limit") =>
        {
            ErrorClass::ContextOverflow
        }
        // A model that turns thinking off its own way refuses `disabled`
        // naming that way, `between_tools`, and only the words say so: the
        // adapter sends the call again so. The refusal of `between_tools`
        // itself names it as `thinking.type.between_tools`, unquoted, and is
        // not this.
        (400, _) if message.contains(BETWEEN_TOOLS_NAMED) => ErrorClass::UnsupportedParameter,
        (400, _) => ErrorClass::InvalidRequest,
        (401, _) => ErrorClass::Authentication,
        (402 | 403, _) => ErrorClass::Authorization,
        // A model or an endpoint that does not exist is the deployment's; a
        // request too large stays the request's.
        (404, _) => ErrorClass::NotFound,
        (413, _) => ErrorClass::InvalidRequest,
        (429, _) => ErrorClass::RateLimit,
        (504, _) => ErrorClass::Timeout,
        (529, _) => ErrorClass::Overloaded,
        (500..=599, _) => ErrorClass::ProviderInternal,
        _ => ErrorClass::Unknown,
    };
    let mut error = ProviderError::new(
        class,
        format!(
            "{} ({}){}",
            if message.is_empty() {
                "no message"
            } else {
                &message
            },
            response.status,
            request_id
                .map(|id| format!(", request {id}"))
                .unwrap_or_default()
        ),
    );
    if !kind.is_empty() {
        error = error.with_provider_code(kind);
    }
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message)
    {
        error = error.with_reported_input_tokens(counted);
    }
    if let Some(seconds) = response
        .header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        error = error.with_retry_after_ms(seconds.saturating_mul(1_000));
    }
    // An error status, which the provider does not bill.
    error.reported()
}

#[async_trait]
impl ProviderAdapter for AnthropicAdapter {
    fn name(&self) -> &str {
        "anthropic"
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::Anthropic
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        // Carried thinking by its blocks' bytes, as each state counts itself.
        let rendering = self.render_with(request, Images::Measured, self.stateful(), self.off())?;
        Ok(measured(
            request,
            &rendering.body,
            |text| self.estimate_text_tokens(text),
            |attachment| self.estimate_attachment_tokens(attachment),
        ))
    }

    /// **Provisional.** The provider's tokenizer is not available offline.
    /// One token per three bytes overestimates ordinary prose and code, which
    /// is the safe direction: the compiler's budget is a ceiling.
    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.len() as u64).div_ceil(3)
    }

    fn natively_represents(&self, schema: &Value) -> bool {
        self.deployment.constraints.supports_structured_output && constrainable(schema)
    }

    async fn invoke(&self, request: InferenceRequest) -> Result<InferenceResult, ProviderError> {
        let invocation_id = request.invocation_id;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(invocation_id, stop);
        let outcome = tokio::select! {
            result = self.send(&request) => result,
            _ = stopped => Err(ProviderError::new(ErrorClass::Cancelled, "cancelled by the runtime")),
        };
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&invocation_id);
        outcome
    }

    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, ProviderError> {
        let prepared =
            crate::scale::prepare_off_executor(&request, self.image_target(&request)).await?;
        let (stateful, off) = (self.stateful(), self.off());
        let rendering = self.render_with(&request, Images::Sent(&prepared), stateful, off)?;
        let (disabled, uses_state) = (rendering.disabled, rendering.uses_state());
        if !disabled && !uses_state {
            return self.open(request, rendering).await;
        }
        // Refused before it streams anything, so sent again whole.
        let again = request.clone();
        match self.open(request, rendering).await {
            Err(error) if disabled && names_its_off(&error) => {
                let between =
                    self.render_with(&again, Images::Sent(&prepared), stateful, Off::BetweenTools)?;
                let answered = self.open(again, between).await;
                self.turned_off_between_tools(&answered);
                answered
            }
            Err(error) if uses_state && refused_as_asked(&error) => {
                let bare = self.render_with(&again, Images::Sent(&prepared), false, off)?;
                let answered = self.open(again, bare).await;
                self.refused_state(&answered);
                answered
            }
            answered => answered,
        }
    }

    async fn cancel(&self, invocation_id: InvocationId) -> Result<(), ProviderError> {
        if let Some(stop) = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&invocation_id)
        {
            let _ = stop.send(());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_flat_schema_is_constrainable() {
        assert!(constrainable(&json!({
            "type": "object",
            "properties": { "count": { "type": "integer" }, "tags": { "type": "array", "items": { "type": "string" } } },
            "required": ["count"],
            "additionalProperties": false
        })));
    }

    #[test]
    fn unsupported_features_route_the_schema_as_not_native() {
        // Per schema, not per deployment.
        for schema in [
            json!({ "type": "object", "properties": {}, "additionalProperties": true }),
            json!({ "type": "object", "properties": {} }),
            json!({ "type": "object", "properties": { "n": { "type": "integer", "minimum": 0 } }, "additionalProperties": false }),
            json!({ "type": "object", "properties": { "s": { "type": "string", "maxLength": 3 } }, "additionalProperties": false }),
            json!({ "$ref": "#/$defs/x", "$defs": { "x": { "type": "string" } } }),
        ] {
            assert!(!constrainable(&schema), "{schema}");
        }
    }

    #[test]
    fn property_names_and_data_are_not_mistaken_for_keywords() {
        // A property called `minimum`, one called `properties`, and data
        // holding keyword-shaped strings are all constrainable.
        for schema in [
            json!({ "type": "object", "properties": { "minimum": { "type": "integer" } }, "required": ["minimum"], "additionalProperties": false }),
            json!({ "type": "object", "properties": { "properties": { "type": "string" } }, "additionalProperties": false }),
            json!({ "type": "object", "properties": { "k": { "type": "string", "enum": ["$ref", "maxLength"], "default": "$ref" } }, "additionalProperties": false }),
            json!({ "type": "object", "properties": { "c": { "const": { "minimum": 1 } } }, "additionalProperties": false }),
        ] {
            assert!(constrainable(&schema), "{schema}");
        }
        // A bound nested inside a real subschema is still found.
        assert!(!constrainable(&json!({
            "type": "object",
            "properties": { "xs": { "type": "array", "items": { "type": "integer", "maximum": 3 } } },
            "additionalProperties": false
        })));
        assert!(!constrainable(
            &json!({ "anyOf": [{ "type": "string", "minLength": 2 }] })
        ));
    }
}
