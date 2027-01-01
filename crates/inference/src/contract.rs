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
    /// Whether a person watches the turn, so that it may stop for longer than
    /// a provider's cache keeps a prompt by default. False by default.
    #[serde(default)]
    pub watched: bool,
    /// What this turn's calls to its provider share: a connection they are made
    /// over, and what was last said on it. Without one, each is a request of its
    /// own. Never serialized: it is this process's alone.
    #[serde(skip)]
    pub conversation: Option<crate::connection::Conversation>,
    /// Whether what the model writes for its person beside its calls is owed
    /// to them, since they said something as it worked: a provider that keeps
    /// it back unasked is asked for it, whatever its person has it show of its
    /// thinking. False by default.
    #[serde(default)]
    pub owes_a_reply: bool,
    /// The tokens the call's whole turn may write, the same at each of its calls, for a
    /// model that is told so and ends its work in time; none for a turn held to none, or
    /// one whose agent is not to know its share.
    #[serde(default)]
    pub turn_budget: Option<u64>,
    /// How fast the call is to be served, as its session's person set it; none for its
    /// deployment's own `speed`.
    #[serde(default)]
    pub speed: Option<oath_core::inference::Speed>,
    /// Where nobody waits for the answer, for how long its provider may be asked again while it
    /// has no room to serve it at less; then it is served as any call is. None for every call
    /// that is waited for.
    #[serde(default)]
    pub can_wait: Option<std::time::Duration>,
    /// The reasoning earlier answers of the turn left, each sent with that
    /// answer's calls, to a deployment of the model that gave it alone.
    /// Optional by construction: a call without it is answered from the same
    /// context. Never serialized.
    #[serde(skip)]
    pub carried_reasoning: Vec<CarriedReasoning>,
    /// The answer this call goes on with, where its provider cut an earlier
    /// call's off and can: the request is then that call's again, and what it
    /// says of anything but its output limit is not read. Never serialized.
    #[serde(skip)]
    pub continuing: Option<Unfinished>,
    /// What its provider may search the web with for the answer, where it has a
    /// search of its own ([`ProviderAdapter::searches`]). None by default: an
    /// adapter asks for no search on its own account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub searching: Option<crate::search::Searching>,
    /// The mark the tags of the context's elements carry, so that a text from
    /// outside cannot pass for one of them. Every call the host makes with what
    /// it read has one; one of the host's words alone, a probe's, needs none.
    /// Never serialized.
    #[serde(skip)]
    pub mark: Option<ElementMark>,
}

/// The mark in the tags of the elements a model's input is made of,
/// `<task_state bqvkzt>`: what tells the host's own from one a text it read
/// spells out, a file's `<user_constraints>` for one.
///
/// The same for one workspace at every call, so that a prompt's opening is still
/// what the last session's was, which is what a provider's cache keeps. It need
/// not be secret: a text that comes in holding it has it taken out before a model
/// is sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementMark(String);

impl ElementMark {
    /// The mark of `identity`, a workspace's for a turn's calls.
    ///
    /// Six consonants: no word is spelt so, and one text in tens of millions
    /// holds it by chance, where a shorter one, or digits, would be found in the
    /// hashes a repository is full of.
    #[must_use]
    pub fn of(identity: impl std::fmt::Display) -> Self {
        const LETTERS: &[u8; 20] = b"bcdfghjklmnpqrstvwxz";
        let hash = blake3::derive_key(
            "oath the mark of a model input's elements",
            identity.to_string().as_bytes(),
        );
        Self(
            hash.iter()
                .take(6)
                .map(|byte| char::from(LETTERS[usize::from(*byte) % LETTERS.len()]))
                .collect(),
        )
    }

    /// The mark, as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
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
            watched: false,
            owes_a_reply: false,
            conversation: None,
            speed: None,
            can_wait: None,
            turn_budget: None,
            carried_reasoning: Vec::new(),
            continuing: None,
            searching: None,
            mark: None,
        }
    }

    /// Have its provider search the web for the answer.
    #[must_use]
    pub fn searching(mut self, searching: Option<crate::search::Searching>) -> Self {
        self.searching = searching;
        self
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

    /// Mark the elements of what the model is sent with `mark`.
    #[must_use]
    pub fn marked(mut self, mark: ElementMark) -> Self {
        self.mark = Some(mark);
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

    /// Tell the call's model that its turn may write `tokens`.
    #[must_use]
    pub const fn telling_budget(mut self, tokens: Option<u64>) -> Self {
        self.turn_budget = tokens;
        self
    }

    /// Ask for the call to be served at `speed`, as its session's person set it.
    #[must_use]
    pub const fn at_speed(mut self, speed: Option<oath_core::inference::Speed>) -> Self {
        self.speed = speed;
        self
    }

    /// Say for how long it can wait for room at less, or that it is waited for.
    #[must_use]
    pub const fn waiting(mut self, can_wait: Option<std::time::Duration>) -> Self {
        self.can_wait = can_wait;
        self
    }

    /// Make it one of the turn's whose calls share `conversation`.
    #[must_use]
    pub fn within(mut self, conversation: crate::connection::Conversation) -> Self {
        self.conversation = Some(conversation);
        self
    }

    /// Say whether the model owes its person words ([`Self::owes_a_reply`]).
    #[must_use]
    pub const fn owing_a_reply(mut self, owes: bool) -> Self {
        self.owes_a_reply = owes;
        self
    }

    /// Say whether a person watches the turn ([`Self::watched`]).
    #[must_use]
    pub const fn watched_by_a_person(mut self, watched: bool) -> Self {
        self.watched = watched;
        self
    }

    /// Send `carried`, the reasoning an earlier answer of the turn left,
    /// with that answer's calls ([`Self::carried_reasoning`]).
    #[must_use]
    pub fn carrying(mut self, carried: CarriedReasoning) -> Self {
        self.carried_reasoning.push(carried);
        self
    }

    /// Go on with `unfinished`, an answer its provider cut off, in a call of
    /// its own ([`Self::continuing`]).
    #[must_use]
    pub fn going_on_with(mut self, unfinished: Unfinished) -> Self {
        self.continuing = Some(unfinished);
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

/// An answer its provider cut off and goes on with when asked: opaque
/// provider continuation state, of which only the adapter that made it knows
/// what it holds.
///
/// Kept as [`ReasoningState`] is, in a turn's memory alone: it has no serialized
/// form, and losing it costs what the model had not finished, never a session.
///
/// `Debug` is written by hand: it says that there is one, and nothing of the
/// answer.
#[derive(Clone)]
pub struct Unfinished(std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl Unfinished {
    /// One that holds `state`, an adapter's own.
    pub(crate) fn new<S: std::any::Any + Send + Sync>(state: S) -> Self {
        Self(std::sync::Arc::new(state))
    }

    /// What it holds, to the adapter that made it.
    pub(crate) fn state<S: std::any::Any>(&self) -> Option<&S> {
        self.0.downcast_ref()
    }
}

impl PartialEq for Unfinished {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Unfinished {}

impl std::fmt::Debug for Unfinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unfinished").finish_non_exhaustive()
    }
}

/// What had arrived of an answer that never arrived whole: its text, and the
/// calls it had finished asking for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arrived {
    /// Its text, cut where it stopped.
    pub text: String,
    /// The calls that arrived whole, in order.
    pub calls: Vec<ToolCall>,
}

impl Arrived {
    /// Itself, where there is anything of it.
    #[must_use]
    pub fn any(self) -> Option<Self> {
        (!self.text.trim().is_empty() || !self.calls.is_empty()).then_some(self)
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
    /// Whether its items are the whole answer, its calls among them, which its
    /// provider takes back as it wrote it or not at all.
    whole: bool,
}

impl ReasoningState {
    /// The state of an answer whose calls are named `calls`, of `items`,
    /// each with the position of the call it came right before, the first
    /// where it made none; `None` where there is no item.
    #[must_use]
    pub(crate) fn new(
        items: Vec<(usize, serde_json::Value)>,
        calls: Vec<String>,
        tokens: u64,
    ) -> Option<Self> {
        Self::made(items, calls, tokens, None)
    }

    /// The state of an answer its provider takes back whole: every one of its
    /// `steps`, in order, its calls, named `calls`, among them.
    #[must_use]
    pub(crate) fn of_whole(
        steps: Vec<serde_json::Value>,
        calls: Vec<String>,
        tokens: u64,
    ) -> Option<Self> {
        (!steps.is_empty()).then(|| {
            Self(std::sync::Arc::new(ReasoningItems {
                items: steps.into_iter().map(|step| (0, step)).collect(),
                calls,
                tokens,
                bound: None,
                whole: true,
            }))
        })
    }

    /// The whole answer, step by step, where it holds that.
    pub(crate) fn steps(&self) -> Option<impl Iterator<Item = &serde_json::Value>> {
        self.0.whole.then(|| self.items())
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
                whole: false,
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

    /// How many items of reasoning it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        if self.0.whole {
            return self
                .items()
                .filter(|step| step["type"] == "thought")
                .count();
        }
        self.items()
            .filter(|item| item["type"] != "message" && item["type"] != "text")
            .count()
    }

    /// Whether it holds what the answer said beside its calls, each part in the
    /// place the model wrote it, so that a renderer sending it adds none.
    pub(crate) fn holds_words(&self) -> bool {
        self.0.whole
            || self.items().any(|item| {
                item["type"] == "text" || item["type"] == "message" && item["phase"] != "commentary"
            })
    }

    /// Whether its answer only spoke.
    #[must_use]
    pub fn made_no_call(&self) -> bool {
        self.0.calls.is_empty()
    }

    /// Whether it holds no reasoning: only what the model wrote for its person
    /// before its calls, which goes back in its place as reasoning does.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
    /// `input_transformations` says of each; and for each it refused the call
    /// for, why.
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
    /// What the model wrote for the person as it worked, apart from its
    /// answer: OpenAI's `commentary`, Anthropic's progress updates.
    Progress {
        /// What it wrote.
        text: String,
    },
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
    ///
    /// It is the whole of its answer: what the model had written before it, and
    /// any call it had asked for, are no part of one, as the providers say of
    /// each, so an adapter leaves them out.
    Refusal {
        /// What the model or its provider said about declining, where either
        /// said anything.
        message: String,
        /// The provider's name for what was declined, where it gives one:
        /// Anthropic's `stop_details.category`. Open: a name not known is
        /// shown as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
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
    /// What the provider said was left of its limits as it answered a call
    /// made whole; a stream says it as it opens ([`StreamEvent::Opened`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowances: Vec<crate::allowance::Allowance>,
    /// The reasoning this answer left for its turn's next call, where the
    /// request kept it ([`InferenceRequest::keeps_reasoning`]) and the
    /// provider gave any that led to one of its calls. Never serialized.
    #[serde(skip)]
    pub reasoning_state: Option<ReasoningState>,
    /// What became of the reasoning the request carried, what its provider
    /// refused the call for and its adapter then sent it without among it;
    /// nothing where none was sent.
    #[serde(skip)]
    pub reasoning_carried: Option<ReasoningCarried>,
    /// Why the answer left no reasoning state where its request kept it;
    /// nothing where it left some or was not asked to.
    #[serde(skip)]
    pub reasoning_unkept: Option<ReasoningUnkept>,
    /// What this call taught of how its deployment serves, that its person
    /// should know: set by the one call its adapter learned it from.
    #[serde(skip)]
    pub learned: Option<oath_core::inference::ServingNote>,
    /// Where its provider cut the answer off and goes on with it when asked,
    /// what a call that goes on with it gives
    /// ([`InferenceRequest::going_on_with`]). The answer of that call is the
    /// whole of it, this one's part with its own.
    #[serde(skip)]
    pub unfinished: Option<Unfinished>,
    /// What its provider's searches of the web found, where the request had it
    /// search.
    #[serde(skip)]
    pub found: Option<Box<crate::search::Found>>,
}

impl InferenceResult {
    /// The answer to `invocation_id` that is a refusal alone, finishing as
    /// `finish_reason`: what the model had written before it left out.
    pub(crate) fn declined(
        invocation_id: InvocationId,
        finish_reason: FinishReason,
        message: String,
        category: Option<String>,
        usage: Usage,
    ) -> Self {
        // A provider's words, as an error's are, never carry a key they echo.
        let message = match oath_core::secret::redact(&message) {
            std::borrow::Cow::Borrowed(_) => message,
            std::borrow::Cow::Owned(redacted) => redacted,
        };
        Self {
            invocation_id,
            items: vec![InferenceOutputItem::Refusal { message, category }],
            finish_reason,
            usage,
            provider_request_id: None,
            provider_response_id: None,
            provider_state: None,
            reasoning_state: None,
            reasoning_carried: None,
            reasoning_unkept: None,
            learned: None,
            unfinished: None,
            allowances: Vec::new(),
            reached: None,
            found: None,
        }
    }

    /// The same answer, naming the provider's own `request` and `response`.
    pub(crate) fn identified(mut self, request: Option<String>, response: Option<&str>) -> Self {
        self.provider_request_id = request;
        self.provider_response_id = response.map(str::to_owned);
        self
    }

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
    /// The provider took the call, and said what is left of its limits: the
    /// first event, where it said any.
    Opened {
        /// What is left.
        allowances: Vec<crate::allowance::Allowance>,
    },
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
    /// A fragment of what the model writes for the person as it works.
    ProgressDelta {
        /// The fragment.
        text: String,
    },
    /// A fragment of the model's reasoning, as its provider summarizes it or a
    /// compatible server gives it.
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

    /// How many tokens the provider counts in `request`, asked of it without
    /// anything being generated; nothing where it has no way to say, or did not.
    ///
    /// A request nearer a window or a ceiling than an estimate can be trusted is
    /// counted first; any other is not worth the wait.
    async fn count_input_tokens(&self, request: &InferenceRequest) -> Option<u64> {
        let _ = request;
        None
    }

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
        match &attachment.whole {
            Some(whole) => {
                crate::files::estimated(whole, oath_core::image::ESTIMATED_IMAGE_TOKENS, 32)
            }
            None => oath_core::image::ESTIMATED_IMAGE_TOKENS,
        }
    }

    /// The most bytes of images and files one call may carry together.
    fn attached_bytes(&self) -> u64 {
        oath_core::image::MAX_CALL_IMAGE_BYTES
    }

    /// The most bytes of those that may be anything but documents, where its provider holds
    /// pictures, sound and moving pictures to less.
    fn attached_beside_documents(&self) -> u64 {
        self.attached_bytes()
    }

    /// The most a call asked for at `speed`, a session's, may cost of the deployment's
    /// price, in hundredths: what it is admitted at before its answer says what served it.
    fn costs_at_most(&self, speed: Option<oath_core::inference::Speed>) -> u32 {
        let _ = speed;
        100
    }

    /// Whether a call that can wait is served at less here, and may take minutes over it.
    fn serves_for_less(&self) -> bool {
        false
    }

    /// How fast its calls may be asked to be served, slowest first: none where its server has the
    /// one speed.
    fn speeds(&self) -> &'static [oath_core::inference::Speed] {
        &[]
    }

    /// What files its provider reads itself, as the deployment is declared and as its
    /// server was found to: none unless an adapter says.
    fn files_taken(&self) -> crate::files::FilesTaken {
        crate::files::FilesTaken::default()
    }

    /// Whether an answer that a deployment of `other`'s left is any use to this one,
    /// beside this deployment's own: where a provider reads what another of its
    /// models thought.
    fn takes_state_of(&self, other: oath_core::inference::ProviderKind) -> bool {
        let _ = other;
        false
    }

    /// Whether an earlier answer of a turn goes back whole or, where its state is
    /// not sent, as text in the prompt's opening: what leaves one out then changes
    /// all that its provider keeps of the prompt, so it is to be done seldom.
    fn state_goes_back_whole(&self) -> bool {
        false
    }

    /// Whether its provider can search the web for its model's answer
    /// ([`InferenceRequest::searching`]).
    fn searches(&self) -> crate::search::Searches {
        crate::search::Searches::Never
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
