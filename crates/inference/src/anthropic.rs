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
//! is the result's [`ReasoningCarried`].
//!
//! # What a server refuses
//!
//! A call refused for something a server may not take is sent again without that
//! one thing, in the order Anthropic gives: without what it does not know, by
//! the name its refusal gives it; then without the thinking carried, its calls
//! still calls; then, with thinking on, with its calls written out as text
//! (`without`). What is learned holds as widely as the refusal says: something
//! a server does not know, or a proxy's refusal, for the adapter's life; one
//! turn's thinking that Anthropic itself refused, for that turn, which lets it
//! go.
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
//! Four blocks are marked `cache_control` of type `ephemeral`, the most the API
//! allows. Two are on what stays the same from turn to turn: the system prompt's
//! last block, or the last tool's where no system prompt is sent, and the block
//! the stable fragments end in, which the shared renderer's split puts at the
//! front of the user message. Where tools are offered, so that another call may
//! follow, two are on what the turn adds: the last block of what the newest
//! answer's calls returned, which the next call reads up to, and that of the
//! message before it, which this one does. The API looks back twenty blocks from
//! a mark for what an earlier call wrote, and one answer may make more calls
//! than that.
//!
//! What stays the same is kept for an hour rather than five minutes while a
//! person watches the turn, who may take longer than that to answer it, or as
//! the deployment's person says ([`PromptCache`]).
//!
//! A request of more than [`MANY_IMAGES`] images sends none past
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
use oath_core::inference::{
    FinishReason, ModelConstraints, ReasoningIntensity, ServingNote, Usage,
};
use serde_json::{Value, json};

use crate::access::{Access, Call, KeyIn};
use crate::configuration::{PromptCache, ThinkingShown};
use crate::contract::{
    Arrived, CarriedReasoning, InferenceOutputItem, InferenceRequest, InferenceResult,
    InferenceStream, ProviderAdapter, ReasoningCarried, ReasoningState, ReasoningUnkept,
    StreamEvent, ToolCall, Unfinished,
};
use crate::credential::{CredentialBinding, CredentialResolver, TokenSource};
use crate::error::{ErrorClass, ProviderError};
use crate::fitting;
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::places::ClaudeAt;
use crate::wire::{
    Answered, Exchange, Images, Pairing, Part, Rendered, bounded, exchanges, measured, reach,
    reached_through, refused_as_asked, split, tool_names, transport_error,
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
pub const API_VERSION: &str = "2026-10-21";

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

/// The beta a request is sent under for its provider to go on with an answer
/// it cuts off at the output limit: the answer then carries a token, and a call
/// with it goes on from where the answer stopped, inside a call's arguments or
/// its thinking too.
///
/// **Provisional**: a beta, read 2026-12-28 from Anthropic's documentation of
/// resumable messages. A server that does not know it is asked without it.
pub const RESUMPTION_BETA: &str = "resumption-2026-10-08";

/// The beta under which a model's progress updates come with their text, told
/// from its reasoning, which stays empty.
///
/// **Provisional**: as [`RESUMPTION_BETA`]. A model without it refuses the
/// display it names, and a summary of its reasoning is asked for instead.
pub const UPDATES_BETA: &str = "thinking-display-updates-2026-08-18";

/// The beta under which a stream carries a line as each part of a model's
/// reasoning begins.
///
/// **Provisional**: as [`RESUMPTION_BETA`].
pub const TITLES_BETA: &str = "thinking-display-titles-2026-12-01";

/// What a progress update says that the model had not finished when it was cut
/// off, exactly: the provider's words, not the model's.
const UPDATE_CUT: &str = "This part of the response was interrupted before it finished.";

/// What a request asks its thinking blocks to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Display {
    /// What the model writes for its person as it works, and nothing of its
    /// reasoning.
    Updates,
    /// A line as each part of its reasoning begins.
    Titles,
    /// A summary of its reasoning.
    Summaries,
}

impl Display {
    /// As the API names it.
    const fn name(self) -> &'static str {
        match self {
            Self::Updates => "updates",
            Self::Titles => "titles",
            Self::Summaries => "summarized",
        }
    }

    /// The beta it is asked for under, where it is one.
    const fn beta(self) -> Option<&'static str> {
        match self {
            Self::Updates => Some(UPDATES_BETA),
            Self::Titles => Some(TITLES_BETA),
            Self::Summaries => None,
        }
    }
}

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

/// What this adapter sends that a server may not take: all of it, until the
/// server refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Takes {
    /// A tool's arguments as they are written: `eager_input_streaming`.
    eager: bool,
    /// What becomes of a carried block whose prefix changed, under
    /// [`THINKING_BINDING_BETA`].
    binding: bool,
    /// The thinking earlier answers left, before the calls it led to.
    carries: bool,
    /// Whether an answer's thinking is kept for the turn's next call.
    keeps: bool,
    /// A turn's calls as pairs while its model thinks.
    pairs: bool,
    /// Going on with an answer cut off, under [`RESUMPTION_BETA`].
    resumes: bool,
    /// Examples of a tool's calls in a field of their own, `input_examples`.
    examples: bool,
    /// Progress updates asked for by name.
    updates: bool,
    /// Titles of its reasoning asked for by name.
    titles: bool,
    /// Summaries of its reasoning asked for by name.
    summaries: bool,
    /// Where in a document what the model says stands: `citations`.
    cites: bool,
    /// Thinking its model decides the length of; or else as many tokens of it as its
    /// level is worth.
    adaptive: bool,
    /// Its tools' calls held to their schemas, where its model cannot go on with an answer
    /// cut off, which a call so held would keep it from.
    strict: bool,
}

impl Takes {
    const ALL: Self = Self {
        eager: true,
        binding: true,
        carries: true,
        keeps: true,
        pairs: true,
        resumes: true,
        examples: true,
        updates: true,
        titles: true,
        summaries: true,
        cites: true,
        adaptive: true,
        strict: true,
    };

    /// All of it but `display`.
    const fn unshown(self, display: Display) -> Self {
        match display {
            Display::Updates => Self {
                updates: false,
                ..self
            },
            Display::Titles => Self {
                titles: false,
                ..self
            },
            Display::Summaries => Self {
                summaries: false,
                ..self
            },
        }
    }
}

/// What a request sent of what its server may not take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Used {
    /// As [`Takes::eager`].
    eager: bool,
    /// As [`Takes::binding`].
    binding: bool,
    /// Whether it carried any thinking.
    carried: bool,
    /// Whether it sent pairs with thinking on.
    paired: bool,
    /// As [`Takes::resumes`].
    resumes: bool,
    /// What it asked its thinking blocks to hold.
    display: Option<Display>,
    /// As [`Takes::adaptive`].
    adaptive: bool,
    /// As [`Takes::strict`].
    strict: bool,
}

/// How widely what a request was sent without is left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// For this call: its server knows it, and refused what this one sent.
    ThisCall,
    /// For the adapter's life, once the call is answered.
    ForLife,
    /// For its life where the next try is answered; put back where it is not,
    /// since it was then not the cause.
    IfAnswered,
}

/// What to send of a request its server refused saying `said`, where it sent
/// what `used` says, and how widely what is left out holds; nothing where
/// nothing it sent could be the cause. `own` says the server is Anthropic's,
/// which knows everything here, so that what it refuses is this call's and no
/// more; `guess` that what a server may never have heard of is left out though
/// it names none of it.
fn without(takes: Takes, used: Used, said: &str, own: bool, guess: bool) -> Option<(Takes, Holds)> {
    let learned = if own { Holds::ThisCall } else { Holds::ForLife };
    if used.eager && said.contains("eager_input_streaming") {
        let less = Takes {
            eager: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    if used.binding && (said.contains("block_binding") || said.contains(THINKING_BINDING_BETA)) {
        let less = Takes {
            binding: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    if takes.cites && said.contains("citation") {
        let less = Takes {
            cites: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    if takes.examples && said.contains("input_examples") {
        let less = Takes {
            examples: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    if used.resumes && said.contains("resumption") {
        let less = Takes {
            resumes: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    if let Some(display) = used.display
        && said.contains("display")
    {
        return Some((takes.unshown(display), Holds::ForLife));
    }
    if used.adaptive && said.contains("adaptive") {
        let less = Takes {
            adaptive: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    if used.strict
        && ["strict", "too complex", "optional parameters"]
            .iter()
            .any(|word| said.contains(word))
    {
        let less = Takes {
            strict: false,
            ..takes
        };
        return Some((less, Holds::ForLife));
    }
    // One that names the part it refused said which it was.
    let named = ["messages.", "thinking.", "tools.", "system"]
        .iter()
        .any(|part| said.contains(part));
    if guess && !named && (used.resumes || used.display.is_some()) {
        let less = Takes {
            resumes: false,
            examples: false,
            updates: false,
            titles: false,
            summaries: false,
            ..takes
        };
        return Some((less, Holds::IfAnswered));
    }
    if used.carried {
        let less = Takes {
            carries: false,
            keeps: own,
            ..takes
        };
        return Some((less, learned));
    }
    if used.paired {
        let less = Takes {
            pairs: false,
            keeps: false,
            ..takes
        };
        return Some((less, learned));
    }
    None
}

/// The most a picture of a document's page costs, on every model.
const DOCUMENT_PAGE_TOKENS: u64 = 1_568;

/// The most bytes of a document a call carries to Anthropic's own API, which takes 128 MB a
/// request, and to a cloud that serves its models, which takes as little as 20.
///
/// **Provisional**: the one is the most this host reads of a file, twice of which fits a
/// request once written as text; the other fits the smaller request.
const OWN_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;
const DOCUMENT_BYTES: u64 = 14 * 1024 * 1024;

/// What a message shows, as the API takes it: an image, or a document with its name, and
/// where in it what the model says stands asked for where it `cites`.
fn shown(part: &Part, cites: bool) -> Value {
    match part {
        Part::Text(text) => json!({ "type": "text", "text": text }),
        Part::Image {
            media_type, data, ..
        } => json!({
            "type": "image",
            "source": { "type": "base64", "media_type": media_type, "data": data },
        }),
        Part::File { whole, data, .. } => {
            let mut document = json!({
                "type": "document",
                "source": { "type": "base64", "media_type": whole.essence, "data": data },
                "title": whole.title(),
            });
            if cites {
                document["citations"] = json!({ "enabled": true });
            }
            document
        }
    }
}

/// Where what a text block says stands in the documents it was given, by `citations`, the
/// block's: written after it as every provider's model is asked to write it, by its page
/// in the file.
fn cited(citations: &Value) -> String {
    citations
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| {
            let (name, first) = oath_core::look::Whole::titled(one["document_title"].as_str()?);
            let words = one["cited_text"].as_str()?;
            // Quotation marks within it would end it early.
            let words = words.replace(['"', '“', '”'], "'");
            let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
            let page = one["start_page_number"]
                .as_u64()
                .map_or_else(String::new, |page| {
                    format!(" p. {}", page.saturating_sub(1) + u64::from(first))
                });
            Some(format!("[[{name}{page}: \"{words}\"]]"))
        })
        .collect()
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
    /// Whether its tools' arguments are asked for as they are written, where
    /// it is streamed.
    eager: bool,
    /// Whether it says what becomes of a block whose prefix changed, and so
    /// goes under [`THINKING_BINDING_BETA`].
    binding: bool,
    /// Whether its provider is asked to go on with its answer, should it be
    /// cut off.
    resumes: bool,
    /// What its thinking blocks are asked to hold.
    display: Option<Display>,
    /// Whether what its thinking blocks hold is the model's words for its
    /// person: asked for so, or as a model that thinks between its calls
    /// alone writes them.
    updates: bool,
    /// What the call was refused for before it was sent so.
    lost: Lost,
}

/// What a call was refused for and then sent without.
#[derive(Debug, Clone, Default)]
struct Lost {
    /// How many blocks of carried thinking.
    blocks: usize,
    /// The model calls that left them, which the turn lets go of.
    responses: Vec<u32>,
    /// Why, in the provider's words.
    why: String,
    /// What its person should know of the deployment for it.
    learned: Option<ServingNote>,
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
    /// What it sends of what a server may not take, streamed or not.
    fn used(&self, streamed: bool) -> Used {
        Used {
            eager: streamed && self.eager,
            binding: self.binding,
            carried: self.carried > 0,
            paired: self.paired,
            resumes: self.resumes,
            display: self.display,
            adaptive: self.body["thinking"]["type"] == "adaptive",
            strict: self.body["tools"]
                .as_array()
                .is_some_and(|tools| tools.iter().any(|tool| tool["strict"] == true)),
        }
    }

    /// The betas it goes under.
    fn betas(&self) -> Vec<&'static str> {
        [
            self.binding.then_some(THINKING_BINDING_BETA),
            self.resumes.then_some(RESUMPTION_BETA),
            self.display.and_then(Display::beta),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// A call as it was sent, and what reading its answer needs: what a call that
/// goes on with that answer sends again.
#[derive(Debug)]
struct Sending {
    body: Value,
    /// The rendered tool names, back to the catalogue's.
    names: HashMap<String, String>,
    betas: Vec<&'static str>,
    /// Whether its answer is a value of a schema.
    schema: bool,
    kept: Kept,
}

impl Sending {
    /// `rendering`, `request`'s, as it is sent.
    fn of(request: &InferenceRequest, rendering: Rendering) -> Self {
        Self {
            kept: Kept::from(&rendering),
            betas: rendering
                .betas()
                .into_iter()
                .chain(crate::serving::Asks::betas(&rendering.body))
                .collect(),
            names: rendering.names,
            body: rendering.body,
            schema: request.output_schema.is_some(),
        }
    }
}

/// An answer the provider cut off and goes on with: what its call sent, the
/// blocks it had finished, and the token that says where it stopped.
struct Cut {
    sending: Arc<Sending>,
    blocks: Vec<Value>,
    /// Nothing for one it only paused, its searches taking long, which goes on
    /// from its blocks alone.
    token: Option<String>,
}

impl Cut {
    /// What `message`, the answer to `sending`, leaves to go on with, where
    /// `blocks` are those of the whole answer so far that are finished;
    /// nothing where its provider gave no token.
    fn of(sending: &Arc<Sending>, message: &Value, blocks: Vec<Value>) -> Option<Unfinished> {
        if message["stop_reason"] == "pause_turn" {
            return Some(Unfinished::new(Self {
                sending: Arc::clone(sending),
                blocks,
                token: None,
            }));
        }
        let resumption = &message["stop_details"]["resumption"];
        (message["stop_reason"] == "max_tokens" && resumption["type"] == "available")
            .then(|| resumption["token"].as_str())
            .flatten()
            .map(|token| {
                Unfinished::new(Self {
                    sending: Arc::clone(sending),
                    blocks,
                    token: Some(token.to_owned()),
                })
            })
    }

    /// The body of a call that goes on with it, for at most `max_tokens` more.
    fn body(&self, max_tokens: u64) -> Value {
        let mut body = self.sending.body.clone();
        if !self.blocks.is_empty()
            && let Some(messages) = body["messages"].as_array_mut()
        {
            messages.push(json!({ "role": "assistant", "content": self.blocks }));
        }
        match &self.token {
            Some(token) => body["resumption"]["token"] = json!(token),
            None => crate::search::Searching::less(&mut body, &self.blocks),
        }
        body["max_tokens"] = json!(max_tokens);
        body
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
    lost: Lost,
    /// Whether a thinking block's text is what the model wrote for its person,
    /// and not a view of its reasoning.
    updates: bool,
    /// Where it asked to be run.
    place: Value,
}

impl From<&Rendering> for Kept {
    fn from(rendering: &Rendering) -> Self {
        Self {
            keep: rendering.keep,
            carried: rendering.carried,
            bound: rendering.bound,
            placed: rendering.placed.clone(),
            refused: rendering.refused,
            lost: rendering.lost.clone(),
            updates: rendering.updates,
            place: rendering.body["inference_geo"].clone(),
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
    /// What the model wrote beside its calls, as a text block, where it wrote
    /// anything.
    words: Option<Value>,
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
    answer: &Exchange<'_>,
) -> Option<(&'q CarriedReasoning, Vec<usize>)> {
    let names: Vec<&str> = answer.pairs.iter().map(|pair| pair.name.as_str()).collect();
    let carried = request.carried_for(answer.response)?;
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

/// How long one call answered whole may take, and a streamed one to begin,
/// when the deployment names no limit.
///
/// **Provisional.** Ten minutes is as long as Anthropic asks an unstreamed
/// request to be expected to take. A stream that has begun is held to its going
/// quiet instead ([`crate::sse::StreamBounds`]).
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
    /// Where its endpoint is, and so what a call says there.
    at: ClaudeAt,
    /// Which workspace its calls are made in, where the place asks.
    workspace: Option<String>,
    access: Access,
    transport: Arc<dyn HttpTransport>,
    inflight: Arc<Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>>,
    bounds: crate::sse::StreamBounds,
    cache: PromptCache,
    shown: ThinkingShown,
    /// What its server takes, as far as it has refused anything.
    takes: Mutex<Takes>,
    /// Whether its server refused thinking turned off as `disabled`, naming
    /// `between_tools`, and answered that: it turns thinking off so for the
    /// rest of its life.
    off_between_tools: AtomicBool,
    /// Whether its server counts a prompt it is asked to.
    counts: AtomicBool,
    /// The schemas its server refused.
    refused: fitting::Refused,
    /// What its server was found to take of files.
    files: crate::files::Refusals,
    /// How it asks to be served.
    asks: crate::serving::Asks,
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
        Self::reached_by(deployment, Access::key(resolver), transport)
    }

    /// An adapter for `deployment` with no key: `tokens` gives the access each
    /// call sends, as a bearer, and is told when the API refuses it.
    #[must_use]
    pub fn on_tokens(
        deployment: AnthropicDeployment,
        tokens: Arc<dyn TokenSource>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self::reached_by(deployment, Access::tokens(tokens), transport)
    }

    /// An adapter for `deployment`, `access` saying who calls.
    #[must_use]
    pub fn reached_by(
        deployment: AnthropicDeployment,
        access: Access,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        let at = ClaudeAt::of(&deployment.endpoint);
        Self {
            at,
            workspace: None,
            deployment,
            access,
            transport,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            bounds: crate::sse::StreamBounds::default(),
            cache: PromptCache::default(),
            shown: ThinkingShown::default(),
            takes: Mutex::new(Takes::ALL),
            counts: AtomicBool::new(true),
            refused: fitting::Refused::default(),
            files: crate::files::Refusals::default(),
            asks: crate::serving::Asks::default().at_one_speed(!at.hurries()),
            off_between_tools: AtomicBool::new(false),
        }
    }

    /// The same adapter, its calls made in `workspace`: which of an account's, where Anthropic
    /// is reached through Amazon and asks.
    #[must_use]
    pub fn in_workspace(mut self, workspace: Option<String>) -> Self {
        self.workspace = workspace;
        self
    }

    /// The same adapter, asking to be served as `serving` says: a deployment's `speed` and
    /// the settings beside it.
    #[must_use]
    pub fn served_as(mut self, serving: crate::serving::Serving) -> Self {
        self.asks = crate::serving::Asks::of(serving).at_one_speed(!self.at.hurries());
        self
    }

    /// The same adapter, each of its calls said to be for `person`: a deployment's `identify`.
    #[must_use]
    pub fn known_as(mut self, person: Option<String>) -> Self {
        self.asks.known_as(person);
        self
    }

    /// The same adapter, its streams held to `bounds` rather than
    /// [`crate::sse::StreamBounds::default`]: a deployment's
    /// `first_event_seconds` and `stall_seconds`.
    #[must_use]
    pub const fn with_stream_bounds(mut self, bounds: crate::sse::StreamBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The same adapter, keeping prompts in its provider's cache as `cache`
    /// says: a deployment's `prompt_cache`.
    #[must_use]
    pub const fn with_prompt_cache(mut self, cache: PromptCache) -> Self {
        self.cache = cache;
        self
    }

    /// The same adapter, asking its provider to show of its model as it works
    /// what `shown` says: a deployment's `thinking_shown`.
    #[must_use]
    pub const fn with_thinking_shown(mut self, shown: ThinkingShown) -> Self {
        self.shown = shown;
        self
    }

    /// What `request` asks its thinking blocks to hold, of what `takes` says
    /// its server takes. What a model writes for its person is asked for
    /// always, since it is kept; its reasoning only where a person watches.
    /// What it is asked changes neither what its server has cached nor what
    /// the thinking it is given back is held to.
    const fn display(&self, request: &InferenceRequest, takes: Takes) -> Option<Display> {
        match self.shown {
            _ if request.owes_a_reply && takes.updates => Some(Display::Updates),
            ThinkingShown::Off => None,
            ThinkingShown::Updates if !takes.updates => None,
            ThinkingShown::Titles if takes.titles && request.watched => Some(Display::Titles),
            ThinkingShown::Auto | ThinkingShown::Updates | ThinkingShown::Titles
                if takes.updates =>
            {
                Some(Display::Updates)
            }
            _ if takes.summaries && request.watched => Some(Display::Summaries),
            _ => None,
        }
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
        self.render_with(request, Images::Sent(&prepared), self.takes(), self.off())
            .map(|rendering| (rendering.body, rendering.names))
    }

    /// What its server takes, as far as it has refused anything.
    fn takes(&self) -> Takes {
        *self
            .takes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the server is Anthropic's own, which knows everything this
    /// adapter sends.
    const fn own(&self) -> bool {
        self.at.is_anthropics()
    }

    /// Whether a request to it may be as large as Anthropic's own API takes.
    const fn reads_all(&self) -> bool {
        self.own() && self.at.most_bytes().is_none()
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
    /// or, to be measured, left empty, sending what `takes` says its server
    /// takes, and thinking turned off as `off` says. A request it cannot render
    /// is never sent.
    fn render_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        takes: Takes,
        off: Off,
    ) -> Result<Rendering, ProviderError> {
        self.rendered_with(request, images, takes, off)
            .map_err(ProviderError::not_sent)
    }

    /// [`Self::render_with`]'s rendering, its failures not yet marked.
    fn rendered_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        takes: Takes,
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
        let pairing = if thinks && !takes.pairs {
            Pairing::Text
        } else {
            Pairing::Native
        };
        let keep = takes.keeps && takes.pairs && thinks && request.keeps_reasoning;
        let carry = keep && takes.carries;
        let Rendered {
            system,
            user,
            stable_end,
            pairs,
            words,
            mut after,
        } = split(request, constraints, images, pairing)?;
        let (mut tools, names) = render_tools(request, takes.examples)?;
        if self.own() && !takes.resumes && takes.strict {
            hold_to_schemas(&mut tools);
        }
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
        let lasting = self.cache.lasts(request.watched, true);
        // Never with an answer held to a schema, which the API refuses.
        let cites = takes.cites && request.output_schema.is_none();
        let mut content: Vec<Value> = Vec::new();
        for (index, part) in user.into_iter().enumerate() {
            let at = stable_end
                .filter(|end| end.part == index && self.cache.marks())
                .map(|end| end.at);
            match part {
                Part::Text(text) => match at {
                    Some(Some(cut)) if cut < text.len() => {
                        let (stable, rest) = text.split_at(cut);
                        content.push(cached(json!({ "type": "text", "text": stable }), lasting));
                        content.push(json!({ "type": "text", "text": rest }));
                    }
                    Some(_) => {
                        content.push(cached(json!({ "type": "text", "text": text }), lasting));
                    }
                    None => content.push(json!({ "type": "text", "text": text })),
                },
                Part::Image { .. } | Part::File { .. } => {
                    let block = shown(&part, cites);
                    content.push(if at.is_some() {
                        cached(block, lasting)
                    } else {
                        block
                    });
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
        for made in exchanges(&pairs, &after) {
            let carrying = carry.then(|| carried_with(request, &made)).flatten();
            let answer = made.pairs;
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
            let mut results: Vec<Value> = order
                .iter()
                .map(|&at| &answer[at])
                .map(|pair| {
                    let mut content = vec![json!({ "type": "text", "text": pair.output })];
                    content.extend(pair.images.iter().map(|part| shown(part, cites)));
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
            // What came since, after every result, as the API asks of a message that holds
            // both.
            results.extend(
                after
                    .remove(&made.response)
                    .iter()
                    .flatten()
                    .map(|part| match part {
                        Part::Text(text) => json!({ "type": "text", "text": text }),
                        part => shown(part, cites),
                    }),
            );
            let results = json!({ "role": "user", "content": results });
            let words = words
                .get(&made.response)
                .map(|text| json!({ "type": "text", "text": text }));
            let said: Vec<&Value> = words.iter().chain(&uses).collect();
            prefix.add(&json!({ "role": "assistant", "content": said }));
            prefix.add(&results);
            rendered.push(Answer {
                carrying,
                current,
                words,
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
                words,
                uses,
                mut results,
            },
        ) in rendered.into_iter().enumerate()
        {
            if let Some((kept, _)) = &carrying {
                placed.push((messages.len(), kept.response));
            }
            let content: Vec<Value> = match carrying.filter(|_| current && at >= from) {
                Some((kept, _)) => {
                    carried += kept.state.len();
                    let mut words = words.filter(|_| !kept.state.holds_words());
                    // One that made no call has its thinking and then its words.
                    let alone: Vec<Value> = if uses.is_empty() {
                        kept.state.items().cloned().chain(words.take()).collect()
                    } else {
                        Vec::new()
                    };
                    uses.into_iter()
                        .enumerate()
                        .flat_map(|(position, used)| {
                            kept.state
                                .before(position)
                                .cloned()
                                .chain(words.take())
                                .chain(std::iter::once(used))
                                .collect::<Vec<_>>()
                        })
                        .chain(alone)
                        .collect()
                }
                None => words.into_iter().chain(uses).collect(),
            };
            // An answer nothing is left of, its call too large to be sent again:
            // what came after it goes on with what came before.
            if content.is_empty()
                && let (Some(before), Some(since)) = (
                    messages
                        .last_mut()
                        .and_then(|message| message["content"].as_array_mut()),
                    results["content"].as_array_mut(),
                )
            {
                before.append(since);
                continue;
            }
            messages.push(json!({ "role": "assistant", "content": content }));
            messages.push(results);
        }
        if self.cache.marks() && !tools.is_empty() {
            // The two newest messages of the user's side, each at its last
            // block; one marked already is the stable fragments' end.
            for message in messages.iter_mut().step_by(2).rev().take(2) {
                let last = message["content"]
                    .as_array_mut()
                    .and_then(|content| content.last_mut());
                if let Some(last) = last.filter(|last| {
                    last.get("cache_control").is_none() && last["text"].as_str() != Some("")
                }) {
                    *last = cached(last.take(), false);
                }
            }
        }
        let mut body = json!({
            "model": self.deployment.model,
            "max_tokens": max_tokens,
            "messages": messages,
        });
        // The system prompt and the tools are the prefix that changes least, so
        // its last block is the first breakpoint; the Messages API reads the
        // tools before the system.
        let marked = |block| {
            if self.cache.marks() {
                cached(block, lasting)
            } else {
                block
            }
        };
        if !system.is_empty() {
            body["system"] = json!([marked(json!({
                "type": "text",
                "text": system,
            }))]);
        } else if let Some(last) = tools.last_mut() {
            *last = marked(last.take());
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
        let mut display = None;
        match effort {
            None => {
                body["thinking"] = match off {
                    Off::Disabled => json!({ "type": "disabled" }),
                    Off::BetweenTools => json!({ "type": "between_tools" }),
                };
            }
            Some(None) => {}
            // As many tokens as the level is worth, for a model that takes no level: within
            // what the answer may take, the least it takes left out.
            Some(Some(_)) if !takes.adaptive => {
                let most = max_tokens.saturating_sub(LEAST_THINKING);
                let tokens = thinking_tokens(request.reasoning).min(most);
                if tokens >= LEAST_THINKING {
                    body["thinking"] = json!({ "type": "enabled", "budget_tokens": tokens });
                }
            }
            Some(Some(effort)) => {
                let mut thinking = json!({ "type": "adaptive" });
                // A carried block whose prefix changed in a way the host did
                // not see is dropped, with every block after it, rather than
                // the call refused.
                if carried > 0 && takes.binding {
                    thinking["block_binding"] = json!({ "prefix_mismatch_behavior": DROP_BLOCK });
                }
                display = self.display(request, takes);
                if let Some(display) = display {
                    thinking["display"] = json!(display.name());
                }
                body["thinking"] = thinking;
                output_config.insert("effort".into(), json!(effort));
            }
        }
        if let Some(schema) = &request.output_schema {
            let fitted = self
                .natively_represents(schema)
                .then(|| fitting::fitted(schema, &fitting::ANTHROPIC))
                .flatten();
            let Some(schema) = fitted else {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "the output schema uses a feature this provider cannot constrain to",
                ));
            };
            output_config.insert(
                "format".into(),
                json!({ "type": "json_schema", "schema": schema }),
            );
        }
        if !output_config.is_empty() {
            body["output_config"] = Value::Object(output_config);
        }
        if let Some(searching) = &request.searching {
            searching.anthropic(&mut body);
        }
        // An answer whose form is constrained is not gone on with: no token
        // comes with one. One that searched goes on by itself.
        let resumes =
            takes.resumes && request.output_schema.is_none() && request.searching.is_none();
        if resumes {
            body["resumption"] = json!({ "type": "enabled" });
        }
        Ok(Rendering {
            body,
            names,
            keep,
            carried,
            paired: thinks && !pairs.is_empty(),
            bound: prefix.digest(),
            placed,
            // A request keeping reasoning is rendered without it only once
            // its server refused it.
            refused: request.keeps_reasoning && thinks && !keep,
            disabled: effort.is_none() && off == Off::Disabled,
            eager: takes.eager && !request.tools.is_empty(),
            binding: carried > 0 && takes.binding,
            resumes,
            display,
            // Another server may take the name of a display and give its
            // model's reasoning all the same: only Anthropic's own word for
            // what a block holds is taken, or its person's.
            updates: (self.own() || self.shown == ThinkingShown::Updates)
                && (display == Some(Display::Updates)
                    || effort.is_none() && off == Off::BetweenTools),
            lost: Lost::default(),
        })
    }

    /// `body` as it is sent for `model` under `betas`, and what it is sent with but for who is
    /// calling: each place asks for its version, its betas and its model where it asks.
    fn call<'a>(
        &'a self,
        url: &'a str,
        mut body: Value,
        betas: &[&'static str],
        request: &InferenceRequest,
    ) -> Result<Call<'a>, ProviderError> {
        let unsent = |why: String| ProviderError::new(ErrorClass::InvalidRequest, why).not_sent();
        self.at.wrap(&mut body, API_VERSION, betas);
        let mut headers = vec![(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )];
        if !self.at.says_in_the_body() {
            headers.push((
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(API_VERSION),
            ));
        }
        if self.at != ClaudeAt::AmazonInvoke
            && let Ok(betas) = HeaderValue::from_str(&betas.join(","))
            && !betas.is_empty()
        {
            headers.push((HeaderName::from_static("anthropic-beta"), betas));
        }
        if let Some(workspace) = &self.workspace {
            let workspace = HeaderValue::from_str(workspace).map_err(|e| unsent(e.to_string()))?;
            headers.push((HeaderName::from_static("anthropic-workspace-id"), workspace));
        }
        Ok(Call {
            binding: Some(&self.deployment.binding),
            url,
            headers,
            body: serde_json::to_vec(&body).map_err(|e| unsent(e.to_string()))?,
            timeout: self.deployment.timeout,
            reach: reach(Reach::Anywhere, request),
            key_in: if self.at.key_is_a_bearer() {
                KeyIn::Bearer
            } else {
                KeyIn::Header("x-api-key")
            },
        })
    }

    /// What `request` came to, its files left out where the server takes none, or not one
    /// of these.
    async fn answered(
        &self,
        request: &InferenceRequest,
        streamed: bool,
    ) -> Result<Answered, ProviderError> {
        loop {
            match self.answered_as_served(request, streamed).await {
                Err(error) if self.asks.again(request, &error) => {}
                answered => {
                    self.asks.over(request);
                    return answered;
                }
            }
        }
    }

    /// As [`Self::answered`], served as it asks to be now.
    async fn answered_as_served(
        &self,
        request: &InferenceRequest,
        streamed: bool,
    ) -> Result<Answered, ProviderError> {
        let carried = self.files.carried(request);
        match self.answered_with_files(&carried, streamed).await {
            Err(error) => match self.files.less(&carried, &error) {
                Some(less) => self.answered_with_files(&less, streamed).await,
                None => Err(error),
            },
            answered => answered,
        }
    }

    /// `request` answered, whole or `streamed`, sent again without each thing
    /// its server refuses it for that it may be sent without. Each time it is
    /// sent with less, so it ends.
    async fn answered_with_files(
        &self,
        request: &InferenceRequest,
        streamed: bool,
    ) -> Result<Answered, ProviderError> {
        if let Some(unfinished) = &request.continuing {
            return self.go_on(request, unfinished, streamed).await;
        }
        let prepared =
            crate::scale::prepare_off_executor(request, self.image_target(request)).await?;
        let (mut takes, mut off) = (self.takes(), self.off());
        // What holds for the adapter's life once the call is answered.
        let mut learned = takes;
        // What was sent before what its server may not know was left out on a
        // guess, and whether that was tried.
        let (mut before, mut guessed) = (None, self.own());
        let mut lost = Lost::default();
        loop {
            let mut rendering = self.render_with(request, Images::Sent(&prepared), takes, off)?;
            rendering.lost = lost.clone();
            let wire = crate::serving::Wire::Anthropic;
            self.asks.put(request, &mut rendering.body, wire);
            rendering.lost.learned = rendering
                .lost
                .learned
                .or_else(|| self.asks.learned(request));
            let (used, disabled) = (rendering.used(streamed), rendering.disabled);
            let (blocks, responses) = (
                rendering.carried,
                rendering.placed.iter().map(|(_, response)| *response),
            );
            let responses: Vec<u32> = responses.collect();
            let mut rendering = rendering;
            if streamed {
                // A long argument arrives as it is written, not held back until
                // it is whole: the host judges a call's arguments itself,
                // however they came.
                if rendering.eager {
                    for tool in rendering.body["tools"].as_array_mut().into_iter().flatten() {
                        tool["eager_input_streaming"] = Value::Bool(true);
                    }
                }
                rendering.body["stream"] = Value::Bool(true);
            }
            let sending = Arc::new(Sending::of(request, rendering));
            let sent = self
                .send(request, &sending, &sending.body, Vec::new(), streamed)
                .await;
            let error = match sent {
                Ok(answered) => {
                    *self
                        .takes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = learned;
                    if off == Off::BetweenTools {
                        self.off_between_tools.store(true, Ordering::Relaxed);
                    }
                    return Ok(answered);
                }
                Err(error) => error,
            };
            if disabled && names_its_off(&error) {
                off = Off::BetweenTools;
                continue;
            }
            if let Some(sent) = before.take() {
                (takes, learned) = sent;
            }
            if crate::files::refuses_one(request, &error).is_some() {
                return Err(error);
            }
            let less = refused_as_asked(&error)
                .then(|| without(takes, used, &error.message, self.own(), !guessed))
                .flatten();
            let Some((less, holds)) = less else {
                return Err(self.refused.noting(request.output_schema.as_ref(), error));
            };
            if holds == Holds::IfAnswered {
                before = Some((takes, learned));
                guessed = true;
            }
            if holds != Holds::ThisCall {
                learned = less;
                if learned.pairs != takes.pairs {
                    lost.learned = Some(ServingNote::CallsAsText);
                } else if learned.carries != takes.carries {
                    lost.learned = Some(ServingNote::ReasoningNotCarried);
                }
            }
            if takes.carries && !less.carries {
                lost.blocks = blocks;
                lost.responses = responses;
                lost.why.clone_from(&error.message);
            }
            takes = less;
        }
    }

    /// Go on with `unfinished`, an answer this adapter's provider cut off:
    /// what its call sent, the blocks it finished and its token. The provider
    /// goes on with that call alone, so nothing else of it is sent otherwise,
    /// and a refusal of it is final.
    async fn go_on(
        &self,
        request: &InferenceRequest,
        unfinished: &Unfinished,
        streamed: bool,
    ) -> Result<Answered, ProviderError> {
        let cut = unfinished.state::<Cut>().ok_or_else(|| {
            ProviderError::new(
                ErrorClass::InvalidRequest,
                "the answer to go on with is another deployment's",
            )
            .not_sent()
        })?;
        let most = self.deployment.constraints.output_limit;
        let mut body = cut.body(request.max_output_tokens.unwrap_or(most).min(most));
        if streamed {
            body["stream"] = Value::Bool(true);
        } else if let Some(body) = body.as_object_mut() {
            body.remove("stream");
        }
        self.send(request, &cut.sending, &body, cut.blocks.clone(), streamed)
            .await
    }

    /// Send `body`, `request`'s as `sending` renders it, after `earlier`, the
    /// blocks of the answer it goes on with.
    async fn send(
        &self,
        request: &InferenceRequest,
        sending: &Arc<Sending>,
        body: &Value,
        earlier: Vec<Value>,
        streamed: bool,
    ) -> Result<Answered, ProviderError> {
        if streamed {
            self.open(request.clone(), Arc::clone(sending), body, earlier)
                .await
                .map(Answered::Streamed)
        } else {
            self.post(request, sending, body, &earlier)
                .await
                .map(|result| Answered::Whole(Box::new(result)))
        }
    }

    /// [`Self::send`], unstreamed.
    async fn post(
        &self,
        request: &InferenceRequest,
        sending: &Arc<Sending>,
        rendered: &Value,
        earlier: &[Value],
    ) -> Result<InferenceResult, ProviderError> {
        // Who is calling is read after rendering, so a request this deployment cannot carry
        // never reads the credential at all.
        let url = self
            .at
            .url(&self.deployment.endpoint, &self.deployment.model, false);
        let call = self.call(&url, rendered.clone(), &sending.betas, request)?;
        let sent = Sent::of(rendered, call.body.len());
        let response = self.access.send(self.transport.as_ref(), call).await?;
        reached_through(
            &response,
            normalize(request, &response, sending, earlier, sent),
        )
    }

    /// [`Self::send`], as a stream.
    async fn open(
        &self,
        request: InferenceRequest,
        sending: Arc<Sending>,
        rendered: &Value,
        earlier: Vec<Value>,
    ) -> Result<InferenceStream, ProviderError> {
        let url = self
            .at
            .url(&self.deployment.endpoint, &self.deployment.model, true);
        let call = self.call(&url, rendered.clone(), &sending.betas, &request)?;
        let sent = Sent::of(rendered, call.body.len());
        let mut response = self.access.stream(self.transport.as_ref(), call).await?;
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
        if self.at == ClaudeAt::AmazonInvoke {
            response = crate::aws::unframed(response);
        }
        if !crate::sse::is_event_stream(&mut response).await {
            let whole = response.collect().await.map_err(transport_error)?;
            return reached_through(
                &whole,
                normalize(&request, &whole, &sending, &earlier, sent),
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
                sending,
                earlier,
                request_id,
                id: None,
                usage: serde_json::Map::new(),
                blocks: Vec::new(),
                unfinished: Vec::new(),
                shown: None,
                stop_reason: None,
                stop_details: Value::Null,
                transformations: None,
            },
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
/// API's one type, kept an hour where it is `lasting` and five minutes where it
/// is not.
fn cached(mut block: Value, lasting: bool) -> Value {
    block["cache_control"] = if lasting {
        json!({ "type": "ephemeral", "ttl": "1h" })
    } else {
        json!({ "type": "ephemeral" })
    };
    block
}

/// The least thinking a model that takes a number of tokens for it is given, and the least
/// left for its answer.
const LEAST_THINKING: u64 = 1024;

/// How many tokens of thinking `level` is worth to a model that takes a number.
///
/// **Provisional**: each about twice the one below.
const fn thinking_tokens(level: ReasoningIntensity) -> u64 {
    match level {
        ReasoningIntensity::Off => 0,
        ReasoningIntensity::Minimal => LEAST_THINKING,
        ReasoningIntensity::Low => 4 * 1024,
        ReasoningIntensity::Medium => 8 * 1024,
        ReasoningIntensity::High => 16 * 1024,
        ReasoningIntensity::Xhigh | ReasoningIntensity::Max => 32 * 1024,
    }
}

/// The most tools a request may hold to their schemas, as Anthropic's page on them says.
const MOST_STRICT: usize = 20;

/// Hold each of `tools`' calls to its schema, where the provider can hold to all of it.
fn hold_to_schemas(tools: &mut [Value]) {
    let held = tools.iter_mut().filter(|tool| {
        fitting::fitted(&tool["input_schema"], &fitting::ANTHROPIC).as_ref()
            == Some(&tool["input_schema"])
    });
    for tool in held.take(MOST_STRICT) {
        tool["strict"] = Value::Bool(true);
    }
}

/// The provider's tool definitions, under the names its API accepts
/// ([`crate::wire::tool_names`]), and the map back to catalogue names.
fn render_tools(
    request: &InferenceRequest,
    examples: bool,
) -> Result<(Vec<Value>, HashMap<String, String>), ProviderError> {
    let (tools, names) = tool_names(request)?;
    let tools = tools
        .into_iter()
        .map(|(rendered, tool)| {
            if !examples {
                let (description, schema) = fitting::told(&tool);
                return json!({
                    "name": rendered,
                    "description": description,
                    "input_schema": schema,
                });
            }
            let (schema, examples) = fitting::exemplified(&tool.input_schema);
            let mut tool = json!({
                "name": rendered,
                "description": tool.description,
                "input_schema": schema,
            });
            if !examples.is_empty() {
                tool["input_examples"] = Value::Array(examples);
            }
            tool
        })
        .collect();
    Ok((tools, names))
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

/// The provider's usage in [`Usage`]'s terms: what a model thought in counted
/// within its output, as it is billed, and beside it what a call costs of its
/// deployment's price where it was served another way than that price is for,
/// faster at twice it, or kept to the United States at a tenth more.
fn usage_of(usage: &Value) -> Usage {
    let faster = usage["speed"] == "fast";
    let kept_there = usage["inference_geo"] == "us";
    let percent = if faster { 200 } else { 100 } * if kept_there { 110 } else { 100 } / 100;
    Usage {
        input_tokens: usage["input_tokens"].as_u64().unwrap_or(0),
        output_tokens: usage["output_tokens"].as_u64().unwrap_or(0),
        reasoning_tokens: None,
        thinking_tokens: usage["output_tokens_details"]["thinking_tokens"].as_u64(),
        cached_input_tokens: usage["cache_read_input_tokens"].as_u64(),
        cache_write_tokens: usage["cache_creation_input_tokens"].as_u64(),
        lasting_cache_write_tokens: usage["cache_creation"]["ephemeral_1h_input_tokens"].as_u64(),
        sound_millis: None,
        price_percent: (percent != 100).then_some(percent),
        cost_micros: None,
        provider_reported: true,
        cost_source: None,
        searches: usage["server_tool_use"]["web_search_requests"]
            .as_u64()
            .filter(|made| *made > 0)
            .map(|made| u32::try_from(made).unwrap_or(u32::MAX)),
    }
}

/// Turn a response into a normalized result or a normalized error, `sent` what
/// the request carried.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    sending: &Arc<Sending>,
    earlier: &[Value],
    sent: Sent,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("request-id").map(str::to_owned);
    if response.status != 200 {
        return Err(error_from(response, request_id, Some(sent)));
    }
    let mut body: Value = serde_json::from_slice(&response.body)
        .map_err(|e| crate::error::not_json(response, request_id.as_deref(), &e))?;
    // The whole of an answer gone on with, and what of it goes on: a whole
    // answer's unfinished block is given apart, and only its text is of use.
    let mut content = earlier.to_vec();
    content.extend(body["content"].as_array().into_iter().flatten().cloned());
    let unfinished = Cut::of(sending, &body, content.clone());
    content.extend(
        body["incomplete_content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|block| block["type"] == "incomplete_text")
            .map(|block| json!({ "type": "text", "text": block["text"] })),
    );
    body["content"] = Value::Array(content);
    normalize_body(request, &body, sending, request_id).map(|result| InferenceResult {
        unfinished,
        ..result
    })
}

/// A 200 response's message, whole or rebuilt from its stream.
fn normalize_body(
    request: &InferenceRequest,
    body: &Value,
    sending: &Sending,
    request_id: Option<String>,
) -> Result<InferenceResult, ProviderError> {
    // Read first: a 200 response this adapter refuses was still billed, and
    // the refusal carries what it cost, the whole of it, since the message
    // arrived whole.
    let usage = usage_of(&body["usage"]);
    normalize_answer(request, body, sending, request_id, usage)
        .map_err(|error| error.with_usage(usage).reported())
}

/// A content block as its stream builds it.
enum Block {
    /// What it says, and where in the documents it was given that stands.
    Text(String, Vec<Value>),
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

/// A text block, as the API gives one and takes it back.
fn said(text: &str, citations: &[Value]) -> Value {
    let mut block = json!({ "type": "text", "text": text });
    if !citations.is_empty() {
        block["citations"] = json!(citations);
    }
    block
}

/// Written by hand: a thinking block says how much, never what, so a log
/// line about a stream is no copy of a model's reasoning.
impl std::fmt::Debug for Block {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(text, _) => f.debug_tuple("Text").field(text).finish(),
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
    /// The call as it was sent: what it keeps of the answer's thinking, and
    /// carried of earlier answers', and its tools' names.
    sending: Arc<Sending>,
    /// The blocks of the answer it goes on with, where it goes on with one.
    earlier: Vec<Value>,
    request_id: Option<String>,
    id: Option<String>,
    usage: serde_json::Map<String, Value>,
    blocks: Vec<Block>,
    /// Which of its blocks the provider said it left unfinished.
    unfinished: Vec<usize>,
    /// The last thinking block any text of was shown.
    shown: Option<usize>,
    stop_reason: Option<String>,
    /// What the provider said of a refusal, as `message_delta` gives it.
    stop_details: Value,
    /// What the provider did to the request's input, as `message_start`
    /// says it, or a later `message_delta` again.
    transformations: Option<Value>,
}

impl MessagesStream {
    fn usage_now(&self) -> Usage {
        usage_of(&Value::Object(self.usage.clone()))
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

    /// What the answer leaves to go on with, where its provider cut it off
    /// and can: its finished blocks, as the API takes them back.
    fn left(&self, message: &Value) -> Option<Unfinished> {
        let mut blocks = self.earlier.clone();
        for (at, block) in self.blocks.iter().enumerate() {
            if self.unfinished.contains(&at) {
                continue;
            }
            blocks.push(match block {
                Block::Text(text, citations) => said(text, citations),
                Block::Tool { id, name, input } => json!({
                    "type": "tool_use",
                    "id": id,
                    "name": name,
                    "input": tool_input(input),
                }),
                Block::Thinking(block) => block.clone(),
            });
        }
        Cut::of(&self.sending, message, blocks)
    }

    fn message(&self) -> Value {
        let content: Vec<Value> = self
            .earlier
            .iter()
            .cloned()
            .chain(self.blocks.iter().map(|block| match block {
                Block::Text(text, citations) => said(text, citations),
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
            }))
            .collect();
        let mut message = json!({
            "id": self.id,
            "content": content,
            "stop_reason": self.stop_reason,
            "stop_details": self.stop_details,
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

    fn so_far(&self) -> Option<Arrived> {
        arrived(&self.message(), &self.sending.names)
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
                        "text" => Block::Text(
                            block["text"].as_str().unwrap_or_default().to_owned(),
                            Vec::new(),
                        ),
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
                // What an answer gone on with had written of the block it was
                // cut in comes again, and was shown as it first came.
                let again = data["replayed"] == true;
                let index = data["index"]
                    .as_u64()
                    .and_then(|i| usize::try_from(i).ok())
                    .filter(|i| *i < self.blocks.len())
                    .unwrap_or_else(|| self.blocks.len().saturating_sub(1));
                match (self.blocks.get_mut(index), delta["type"].as_str()) {
                    (Some(Block::Text(_, citations)), Some("citations_delta")) => {
                        citations.push(delta["citation"].clone());
                    }
                    (Some(Block::Text(text, _)), Some("text_delta")) => {
                        let piece = delta["text"].as_str().unwrap_or_default();
                        text.push_str(piece);
                        if !again {
                            out.events.push(StreamEvent::TextDelta {
                                text: piece.to_owned(),
                            });
                        }
                    }
                    (Some(Block::Tool { id, input, .. }), Some("input_json_delta")) => {
                        let piece = delta["partial_json"].as_str().unwrap_or_default();
                        input.push_str(piece);
                        if !again {
                            out.events.push(StreamEvent::ToolCallDelta {
                                call_id: id.clone(),
                                arguments: piece.to_owned(),
                            });
                        }
                    }
                    // Thinking and its signature are rebuilt as the model
                    // wrote them. Its text, where there is any, is what the
                    // model wrote for its person or a view of its reasoning,
                    // and never the answer's.
                    (Some(Block::Thinking(block)), Some("thinking_delta")) => {
                        extend(block, "thinking", &delta["thinking"]);
                        let text = delta["thinking"].as_str().unwrap_or_default().to_owned();
                        if !again && !text.is_empty() && text.trim() != UPDATE_CUT {
                            // One block's from another's.
                            let text = if self.shown.is_some_and(|last| last != index) {
                                format!("\n\n{text}")
                            } else {
                                text
                            };
                            self.shown = Some(index);
                            out.events.push(if self.sending.kept.updates {
                                StreamEvent::ProgressDelta { text }
                            } else {
                                StreamEvent::ReasoningSummaryDelta { text }
                            });
                        }
                    }
                    (Some(Block::Thinking(block)), Some("signature_delta")) => {
                        extend(block, "signature", &delta["signature"]);
                    }
                    _ => {}
                }
            }
            "content_block_stop" => {
                let index = data["index"].as_u64().and_then(|i| usize::try_from(i).ok());
                if data["incomplete"] == true {
                    self.unfinished.extend(index);
                } else if let Some(Block::Text(_, citations)) =
                    index.and_then(|i| self.blocks.get(i))
                {
                    // After all the block says, as the whole answer has them.
                    if !citations.is_empty() && data["replayed"] != true {
                        out.events.push(StreamEvent::TextDelta {
                            text: cited(&json!(citations)),
                        });
                    }
                } else if let Some(Block::Tool { id, name, input }) =
                    index.and_then(|i| self.blocks.get(i))
                    && let Some(catalogued) = self.sending.names.get(name)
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
                if data["delta"]["stop_details"].is_object() {
                    self.stop_details = data["delta"]["stop_details"].clone();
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
                let message = self.message();
                let result = normalize_body(
                    &self.request,
                    &message,
                    &self.sending,
                    self.request_id.clone(),
                )?;
                out.done = Some(InferenceResult {
                    unfinished: self.left(&message),
                    ..result
                });
            }
            "error" => {
                // By the table a response refused before it streamed is read by:
                // a streamed error comes after a `200`.
                let said = &data["error"];
                let message = bounded(said["message"].as_str().unwrap_or_default());
                let (class, words) =
                    crate::codes::anthropic(200, said).unwrap_or((ErrorClass::Unknown, ""));
                let mut error = ProviderError::new(class, crate::codes::before(words, &message))
                    .with_resumes_at(crate::codes::access_resumes(&message));
                if let Some(code) = error_code(said) {
                    error = error.with_provider_code(code);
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

/// What `message`, an answer that never came to its end, holds of one: its text
/// and the calls whose arguments are whole.
fn arrived(message: &Value, names: &HashMap<String, String>) -> Option<Arrived> {
    let mut arrived = Arrived::default();
    for block in message["content"].as_array().into_iter().flatten() {
        match block["type"].as_str() {
            Some("text") => arrived
                .text
                .push_str(block["text"].as_str().unwrap_or_default()),
            Some("tool_use") => {
                let arguments = block[STREAMED_INPUT]
                    .as_str()
                    .map_or_else(|| block["input"].to_string(), str::to_owned);
                if serde_json::from_str::<serde_json::Map<String, Value>>(&arguments).is_ok()
                    && let Some(name) = block["name"].as_str().and_then(|name| names.get(name))
                {
                    arrived.calls.push(ToolCall {
                        call_id: block["id"].as_str().unwrap_or_default().to_owned(),
                        name: name.clone(),
                        arguments,
                    });
                }
            }
            _ => {}
        }
    }
    arrived.any()
}

/// The answer of a 200 response, once its usage has been read.
fn normalize_answer(
    request: &InferenceRequest,
    body: &Value,
    sending: &Sending,
    request_id: Option<String>,
    usage: Usage,
) -> Result<InferenceResult, ProviderError> {
    let Sending {
        names,
        kept,
        schema: schema_requested,
        ..
    } = sending;
    let schema_requested = *schema_requested;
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
            .with_arrived(arrived(body, names))
            .with_usage(usage));
        }
        // What it wrote did not match the schema it was held to, or named a tool it
        // was not offered: discarded whole, as its provider asks, its calls too,
        // and asked for again.
        "schema_enforcement_failed" => {
            return Err(ProviderError::written_badly(
                "the provider could not hold the model to the schema it was asked for, and \
                 discarded the answer",
            ));
        }
        // Its searches took long, and it goes on when asked: cut off, as at a
        // limit.
        "pause_turn" if request.searching.is_some() => FinishReason::Length,
        // Without a search offered, this is a response the request could not
        // have asked for.
        "pause_turn" => {
            return Err(ProviderError::new(
                ErrorClass::Unknown,
                "the provider paused its own tools' work, and none was offered",
            ));
        }
        _ => FinishReason::Unknown,
    };
    if finish_reason == FinishReason::Refusal {
        return Ok(declined(request, body, usage).identified(request_id, body["id"].as_str()));
    }

    let mut texts: Vec<String> = Vec::new();
    let mut calls: Vec<ToolCall> = Vec::new();
    let mut items: Vec<InferenceOutputItem> = Vec::new();
    // The thinking kept, each block with the position of the call it came
    // before, and the blocks not yet followed by one, the answer's text among
    // them.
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
            "text" => {
                let text = block["text"].as_str().unwrap_or_default();
                // In its place among the thinking of the calls it stands before:
                // a block after it is signed over it.
                let citations = &block["citations"];
                if kept.keep && !text.is_empty() {
                    let citations = citations.as_array().map(Vec::as_slice);
                    pending.push(said(text, citations.unwrap_or_default()));
                }
                texts.push(format!("{text}{}", cited(citations)));
            }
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
                // What it wrote for its person is an update of its progress and
                // no reasoning, though it is carried back as thinking is.
                let update = block["thinking"]
                    .as_str()
                    .map(str::trim)
                    .filter(|said| kept.updates && !said.is_empty());
                match update {
                    Some(UPDATE_CUT) => {}
                    Some(said) => items.push(InferenceOutputItem::Progress {
                        text: said.to_owned(),
                    }),
                    None => reasoned = true,
                }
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
            // Read together, below.
            "server_tool_use" | "web_search_tool_result" if request.searching.is_some() => {}
            other => {
                return Err(ProviderError::new(
                    ErrorClass::Unknown,
                    format!("unexpected content block {other:?}"),
                ));
            }
        }
    }

    // One that makes no call may still be gone on from, by what its person says next.
    if calls.is_empty() {
        reasoning.extend(pending.drain(..).map(|block| (0, block)));
    }
    // Words with no thinking among them are the host's to send.
    if !reasoning.iter().any(|(_, block)| block["type"] != "text") {
        reasoning.clear();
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
    let reasoning_carried = (kept.carried + kept.lost.blocks > 0).then(|| {
        let mut withheld = dropped(body);
        withheld.extend((0..kept.lost.blocks).map(|_| kept.lost.why.clone()));
        let mut let_go = let_go(body, &kept.placed);
        let_go.extend(&kept.lost.responses);
        ReasoningCarried {
            sent: kept.carried + kept.lost.blocks,
            withheld,
            let_go,
        }
    });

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
        learned: kept
            .lost
            .learned
            .or_else(|| crate::serving::elsewhere(&kept.place, &body["usage"])),
        unfinished: None,
        allowances: Vec::new(),
        reached: None,
        found: request
            .searching
            .as_ref()
            .map(|_| Box::new(crate::search::Found::of_messages(&body["content"]))),
    })
}

/// A refusal's answer: what `stop_details` says of it, its explanation in the
/// provider's words and its category, and what it cost.
///
/// What the model had written before it is discarded, a complete call among it,
/// as Anthropic asks: "They're incomplete", and a refusal may come after a call
/// it asked for. One that came before anything was written is not billed in
/// some categories, though its usage is reported alike and no field says which:
/// those count nothing.
fn declined(request: &InferenceRequest, body: &Value, usage: Usage) -> InferenceResult {
    let said = &body["stop_details"];
    let category = said["category"].as_str().filter(|name| !name.is_empty());
    let message = said["explanation"]
        .as_str()
        .filter(|said| !said.trim().is_empty())
        .map_or_else(
            || "the model declined to continue, and its provider gave no reason".to_owned(),
            bounded,
        );
    let silent = body["content"].as_array().is_none_or(Vec::is_empty);
    let billed = if silent && UNBILLED_BEFORE_OUTPUT.contains(&category) {
        Usage {
            provider_reported: true,
            ..Usage::default()
        }
    } else {
        usage
    };
    InferenceResult::declined(
        request.invocation_id,
        FinishReason::Refusal,
        message,
        category.map(str::to_owned),
        billed,
    )
}

/// What a refusal before any output is for that Anthropic does not bill it,
/// one in no category among them.
///
/// **Provisional**: as its page on what refusals cost lists them, read
/// 2026-12-28, which says the billed ones can change.
const UNBILLED_BEFORE_OUTPUT: [Option<&str>; 4] = [
    None,
    Some("cyber"),
    Some("cryptanalysis"),
    Some("general_harms"),
];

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

/// What the Messages API names an `error` by: its code where it gives one, and
/// its type.
fn error_code(error: &Value) -> Option<&str> {
    error["details"]["error_code"]
        .as_str()
        .or_else(|| error["type"].as_str())
        .filter(|code| !code.is_empty())
}

/// A non-200 response, normalized, `sent` what the request carried, for a
/// refusal of its size.
fn error_from(
    response: &HttpResponse,
    request_id: Option<String>,
    sent: Option<Sent>,
) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let said = &body["error"];
    let mut message = bounded(said["message"].as_str().unwrap_or_default());
    // A code names one cause where a type and a status cover many; then out of
    // memory and an output cap are read in the words, before the status says
    // anything.
    let known = crate::codes::known(
        response.status,
        crate::codes::anthropic(response.status, said),
        &message,
    );
    if let Some((_, words)) = known {
        message = crate::codes::before(words, &message);
    }
    // A `401` with no error of the provider's was likelier refused on the way
    // than by the provider.
    if response.status == 401 && !said.is_object() && message.is_empty() {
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
    let class = match response.status {
        _ if known.is_some() => known.map_or(ErrorClass::Unknown, |(class, _)| class),
        // An oversized prompt is reported as an ordinary invalid request; the
        // message is the only thing that says it was the window, and the loop
        // needs to know.
        400 if message.contains("prompt is too long")
            || message.contains("exceed context limit") =>
        {
            ErrorClass::ContextOverflow
        }
        // A model that turns thinking off its own way refuses `disabled`
        // naming that way, `between_tools`, and only the words say so: the
        // adapter sends the call again so. The refusal of `between_tools`
        // itself names it as `thinking.type.between_tools`, unquoted, and is
        // not this.
        400 if message.contains(BETWEEN_TOOLS_NAMED) => ErrorClass::UnsupportedParameter,
        400 => ErrorClass::InvalidRequest,
        401 => ErrorClass::Authentication,
        402 => ErrorClass::Billing,
        403 => ErrorClass::Authorization,
        // A model or an endpoint that does not exist is the deployment's; a
        // request too large stays the request's.
        404 => ErrorClass::NotFound,
        413 => ErrorClass::InvalidRequest,
        429 => ErrorClass::RateLimit,
        408 | 504 => ErrorClass::Timeout,
        529 => ErrorClass::Overloaded,
        500..=599 => ErrorClass::ProviderInternal,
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
    if let Some(code) = error_code(said) {
        error = error.with_provider_code(code);
    }
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message)
    {
        error = error.with_reported_input_tokens(counted);
    }
    // An error status, which the provider does not bill.
    crate::codes::Hints::of(response)
        .on(error.with_resumes_at(crate::codes::access_resumes(&message)))
        .reported()
}

#[async_trait]
impl ProviderAdapter for AnthropicAdapter {
    fn name(&self) -> &str {
        "anthropic"
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::Anthropic
    }

    fn attached_bytes(&self) -> u64 {
        if self.reads_all() {
            2 * OWN_DOCUMENT_BYTES
        } else {
            oath_core::image::MAX_CALL_IMAGE_BYTES
        }
    }

    fn costs_at_most(&self, speed: Option<oath_core::inference::Speed>) -> u32 {
        self.asks
            .costs_at_most(speed, crate::serving::Wire::Anthropic)
    }

    fn speeds(&self) -> &'static [oath_core::inference::Speed] {
        self.asks.speeds(crate::serving::Wire::Anthropic)
    }

    fn searches(&self) -> crate::search::Searches {
        self.at.searches()
    }

    fn files_taken(&self) -> crate::files::FilesTaken {
        let constraints = &self.deployment.constraints;
        let taken = crate::files::FilesTaken {
            pdf: Some(crate::files::Most {
                kinds: crate::files::PDF,
                bytes: if self.reads_all() {
                    OWN_DOCUMENT_BYTES
                } else {
                    DOCUMENT_BYTES
                },
                pages: if constraints.context_limit < 1_000_000 {
                    100
                } else {
                    600
                },
                millis: 0,
                tokens: DOCUMENT_PAGE_TOKENS,
            }),
            cites: self.takes().cites,
            ..crate::files::FilesTaken::default()
        };
        self.files
            .within(taken.of(&constraints.supported_modalities))
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        // Carried thinking by its blocks' bytes, as each state counts itself.
        let rendering = self.render_with(request, Images::Measured, self.takes(), self.off())?;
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
    async fn count_input_tokens(&self, request: &InferenceRequest) -> Option<u64> {
        const KEYS: [&str; 6] = [
            "messages",
            "model",
            "output_config",
            "system",
            "thinking",
            "tools",
        ];
        if !self.counts.load(Ordering::Relaxed) {
            return None;
        }
        let request = &*self.files.carried(request);
        let target = self.image_target(request);
        let prepared = crate::scale::prepare_off_executor(request, target)
            .await
            .ok()?;
        let mut rendering = self
            .render_with(request, Images::Sent(&prepared), self.takes(), self.off())
            .ok()?;
        // What is shown of its thinking counts nothing.
        if let Some(thinking) = rendering.body["thinking"].as_object_mut() {
            thinking.remove("display");
        }
        let betas: &[&str] = if rendering.binding {
            &[THINKING_BINDING_BETA]
        } else {
            &[]
        };
        let (endpoint, model) = (&self.deployment.endpoint, &self.deployment.model);
        let url = self.at.counts_at(endpoint, model)?;
        rendering
            .body
            .as_object_mut()?
            .retain(|key, _| KEYS.contains(&key.as_str()));
        let mut call = self.call(&url, rendering.body, betas, request).ok()?;
        let mut field = "input_tokens";
        if self.at == ClaudeAt::AmazonInvoke {
            // Amazon counts a call as it would be made, whole.
            let mut whole: Value = serde_json::from_slice(&call.body).ok()?;
            whole["max_tokens"] = json!(1);
            let whole = crate::aws::base64(whole.to_string().as_bytes());
            call.body = json!({ "input": { "invokeModel": { "body": whole } } })
                .to_string()
                .into_bytes();
            field = "inputTokens";
        } else if self.at == ClaudeAt::GoogleRun {
            let mut whole: Value = serde_json::from_slice(&call.body).ok()?;
            whole["model"] = json!(model);
            call.body = whole.to_string().into_bytes();
        }
        crate::wire::counted(
            &self.access,
            self.transport.as_ref(),
            call,
            field,
            request,
            &self.counts,
        )
        .await
    }

    /// By the provider's formula: a token for each square of 28 pixels an image
    /// covers once it is scaled to what its model reads, and no more than that
    /// model charges for one. One whose size is not known costs the most.
    fn estimate_attachment_tokens(&self, attachment: &oath_core::context::Attachment) -> u64 {
        // Each page of a document is its words and a picture of it.
        if let Some(whole) = &attachment.whole {
            return crate::files::estimated(whole, DOCUMENT_PAGE_TOKENS, 0);
        }
        // The two resolutions its models read at, by the longer side declared.
        let (side, most) = match self.deployment.constraints.image_long_edge {
            Some(edge) if edge <= 1_568 => (1_568, 1_568),
            _ => (2_576, 4_784),
        };
        let target = crate::scale::Target {
            native: Some(side),
            ..crate::scale::Target::default()
        };
        attachment
            .pixels
            .map_or(most, |pixels| target.sent(pixels).patches(28).min(most))
    }

    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.len() as u64).div_ceil(3)
    }

    fn natively_represents(&self, schema: &Value) -> bool {
        self.deployment.constraints.supports_structured_output
            && !self.refused.holds(schema)
            && fitting::fitted(schema, &fitting::ANTHROPIC).is_some()
    }

    async fn invoke(&self, request: InferenceRequest) -> Result<InferenceResult, ProviderError> {
        let invocation_id = request.invocation_id;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(invocation_id, stop);
        let outcome = tokio::select! {
            result = self.answered(&request, false) => result.map(Answered::whole),
            _ = stopped => Err(ProviderError::new(ErrorClass::Cancelled, "cancelled by the runtime")),
        };
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&invocation_id);
        outcome
    }

    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, ProviderError> {
        if request.searching.is_some() {
            return Err(ProviderError::new(
                ErrorClass::InvalidRequest,
                "a search of the web is answered whole, and not as a stream",
            )
            .not_sent());
        }
        // Refused before it streams anything, so sent again whole.
        self.answered(&request, true).await.map(Answered::streamed)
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

    // What a refusal costs is as narrow as it says: a field a server does not
    // know is that field, for good; one turn's thinking Anthropic refused is
    // that call's, and its next is kept; and the same at a proxy, which may
    // know none, is for good.
    #[test]
    fn a_refusal_costs_no_more_than_it_says() {
        let used = Used {
            eager: true,
            binding: true,
            carried: true,
            paired: true,
            resumes: false,
            display: None,
            adaptive: false,
            strict: false,
        };
        let all = Takes::ALL;
        for own in [true, false] {
            assert_eq!(
                without(
                    all,
                    used,
                    "tools.0.eager_input_streaming: Extra inputs",
                    own,
                    !own
                ),
                Some((
                    Takes {
                        eager: false,
                        ..all
                    },
                    Holds::ForLife
                ))
            );
            assert_eq!(
                without(all, used, "thinking.block_binding: Extra inputs", own, !own),
                Some((
                    Takes {
                        binding: false,
                        ..all
                    },
                    Holds::ForLife
                ))
            );
            let said = "messages.1.content.0: Invalid `signature` in `thinking` block";
            let less = Takes {
                carries: false,
                keeps: own,
                ..all
            };
            let holds = if own { Holds::ThisCall } else { Holds::ForLife };
            assert_eq!(without(all, used, said, own, !own), Some((less, holds)));
            let used = Used {
                carried: false,
                ..used
            };
            let headed = Takes {
                pairs: false,
                keeps: false,
                ..less
            };
            assert_eq!(without(less, used, said, own, !own), Some((headed, holds)));
            let used = Used {
                paired: false,
                ..used
            };
            assert_eq!(
                without(headed, used, said, own, !own),
                None,
                "nothing is left"
            );
        }
        // What a server does not know by name is left out for good; and what
        // one says nothing of is tried without, and put back where that was
        // not it.
        let used = Used {
            eager: false,
            binding: false,
            carried: true,
            paired: true,
            resumes: true,
            display: Some(Display::Updates),
            adaptive: false,
            strict: false,
        };
        let unresumed = Takes {
            resumes: false,
            ..all
        };
        let said = "resumption: Extra inputs are not permitted";
        assert_eq!(
            without(all, used, said, false, true),
            Some((unresumed, Holds::ForLife))
        );
        let said = "thinking.adaptive.display: Input should be 'summarized', 'omitted'";
        assert_eq!(
            without(all, used, said, true, false),
            Some((all.unshown(Display::Updates), Holds::ForLife))
        );
        let (bare, holds) = without(all, used, "bad request", false, true).unwrap();
        assert_eq!(holds, Holds::IfAnswered);
        assert!(!bare.resumes && !bare.updates && bare.carries, "{bare:?}");
    }
}
