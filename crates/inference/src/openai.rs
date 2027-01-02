//! The second live provider adapter: OpenAI's Responses API.
//!
//! It is held to the rules [`crate::anthropic`] is, each enforced here rather
//! than trusted upstream: the deployment is the host's, configured by its
//! operator, and nothing a workspace contains can name a model or a
//! capability; the credential is resolved per call through a resolver and
//! goes nowhere but the `Authorization` header; and the transport refuses
//! plain HTTP to anything but a loopback address.
//!
//! What makes it a second provider rather than a second rendering is where it
//! differs from the first, which is what a second adapter to prove the contract
//! survives:
//!
//! * **Rendering.** The system policy and the agent contract are the
//!   request's `instructions`; everything else is one user input item, as
//!   the first adapter has it.
//! * **No provider state.** `store` is `false`, so nothing of a call is kept
//!   at the provider for a later one to build on, and a switch of route
//!   abandons nothing.
//! * **Reasoning** is its `reasoning.effort`, `MINIMAL` to `HIGH`. `OFF` is
//!   `none` to a model that reasons, one the request says reasons unless
//!   told not to ([`InferenceRequest::reasons_by_default`]), since leaving
//!   the setting out asks for the model's own default, which need not be
//!   none; to one that does not reason it sends no setting (as amended). A
//!   model that cannot turn its reasoning off refuses `none`, and the probe's
//!   `reasoning.off` checks, sent with `none` once a higher level answered,
//!   record `OFF` unsupported. A level it does not map is refused, never
//!   approximated. Its reasoning items are private and never become output
//!   items.
//! * **Reasoning state.** Where a request keeps it, an answer's reasoning
//!   items, encrypted by the provider, are the result's opaque
//!   [`ReasoningState`], each with the call it came right before, and a later
//!   call of the turn sends them back verbatim right before those calls, as
//!   OpenAI asks, to the same deployment alone and only where the answer's
//!   calls are sent whole. The host keeps them in memory for the turn and never
//!   stores them; a call without them is answered from the same context. A
//!   request keeping state that asks a level above `OFF` includes
//!   `reasoning.encrypted_content`. A server that refuses a call for its state
//!   is sent it again without, and once that is answered the adapter asks for
//!   and sends no state again. What the provider set aside of what was sent,
//!   its `input_transformations`, is the result's [`ReasoningCarried`].
//! * **Output** is a list of items, messages and function calls apart, a
//!   refusal as a content part of its own, and a response cut short says why
//!   in `incomplete_details`.
//! * **Structured output** is strict JSON Schema under `text.format`, whose
//!   rules differ from the first provider's: every property required, every
//!   object closed, and fewer keywords.
//! * **Usage** counts cached input inside its input and reasoning inside its
//!   output. [`Usage`] keeps cached input apart, so it is taken out of the
//!   input here; reasoning is billed as output, so it is not reported apart.
//!
//! # Images
//!
//! An image `artifact.view` shows the model is an `input_image` part of the
//! user input, a data URL of its bytes, right after the text of the result that
//! showed it, to a deployment that declares `IMAGE`, on a key or on a plan
//! alike; one that does not is refused it. An image past the native long edge
//! its deployment's model declares is scaled to it ([`crate::scale`]); with
//! none declared nothing is scaled, and no bound on many images applies, which
//! this API documents none of.
//!
//! # What is not here yet
//!
//! Documents.
//!
//! # Streaming
//!
//! The answer is read as the Responses API streams it: output text and a
//! function call's arguments as they arrive, and at `response.completed`,
//! `response.incomplete` or `response.failed` the response that event carries,
//! read by the same code as a whole answer. Its items are each item the stream
//! delivered whole, `response.output_item.done`, in its order, then each of
//! that response's the stream did not deliver, so an answer is never less than
//! what was streamed of it: a server may end its stream with a response that
//! lists fewer items than it streamed. Reasoning is not streamed as text, as it
//! is not shown.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::header::HeaderValue;
use oath_core::ids::InvocationId;
use oath_core::inference::{
    FinishReason, ModelConstraints, ReasoningIntensity, ServingNote, Usage,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::access::{Access, Call, KeyIn};
use crate::configuration::{Connection, PromptCache, ThinkingShown};
use crate::connection::OverConnection;
use crate::contract::{
    Arrived, InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream,
    ProviderAdapter, ReasoningCarried, ReasoningState, ReasoningUnkept, StreamEvent, ToolCall,
};
use crate::credential::{CredentialBinding, CredentialResolver, TokenSource};
use crate::error::{ErrorClass, ProviderError};
use crate::fitting;
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::wire::{
    Answered, Images, Pairing, Part, Rendered, bounded, exchanges, measured, reach,
    reached_through, refused_as_asked, split, tool_names, transport_error,
};

/// A part of a user message as the Responses API takes it: an image as a
/// data URL of its bytes, as the API documents one.
fn input_part(part: Part) -> Value {
    input_part_ref(&part)
}

/// As [`input_part`], borrowing the part.
fn input_part_ref(part: &Part) -> Value {
    match part {
        Part::Text(text) => json!({ "type": "input_text", "text": text }),
        Part::Image {
            media_type,
            data,
            closely,
        } => json!({
            "type": "input_image",
            "image_url": format!("data:{media_type};base64,{data}"),
            // What it reads a picture at unasked, which a model before its
            // newest takes for less than the whole of it.
            "detail": if *closely { "original" } else { "auto" },
        }),
        Part::File { whole, data, .. } if whole.essence.starts_with("audio/") => json!({
            "type": "input_audio",
            "audio_url": format!("data:{};base64,{data}", whole.essence),
        }),
        Part::File {
            whole,
            data,
            closely,
        } => json!({
            "type": "input_file",
            "filename": whole.name,
            "file_data": format!("data:{};base64,{data}", whole.essence),
            "detail": if *closely { "high" } else { "auto" },
        }),
    }
}

/// An item of what an answer left, as it is sent back or, to be measured, without its sealed text,
/// which is counted apart.
fn as_carried(item: &Value, images: Images<'_>) -> Value {
    match images {
        Images::Measured if item["type"] == "reasoning" => json!({
            "type": "reasoning",
            "id": item["id"],
            "summary": [],
        }),
        Images::Measured | Images::Sent(_) => item.clone(),
    }
}

/// What the model wrote before its calls, `text`, as the API takes an answer's
/// words back: of `phase`, where it said one, and with no `id`, since nothing of
/// an answer is stored there.
fn assistant_said(text: &str, phase: Option<&str>) -> Value {
    let mut item = json!({
        "type": "message",
        "role": "assistant",
        "content": [{ "type": "output_text", "text": text }],
    });
    if let Some(phase) = phase {
        item["phase"] = json!(phase);
    }
    item
}

/// The Responses API endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://api.openai.com/v1/responses";

/// How long one call answered whole may take, and a streamed one to begin,
/// when the deployment names no limit. **Provisional**, as the first
/// adapter's.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// The name a structured output's schema is sent under. The API asks for
/// one; nothing reads it back.
const SCHEMA_NAME: &str = "result";

/// The most of an image the API takes, in the squares it counts one by: it
/// refuses one past them rather than scaling it.
const IMAGE_SQUARES: crate::scale::Squares = crate::scale::Squares {
    side: 32,
    most: 30_000,
};

/// What a page of a PDF is taken to cost beside its words.
///
/// **Provisional**: OpenAI's pages name no figure; this is a page drawn whole at the size
/// its `high` detail allows a picture.
const FILE_PAGE_TOKENS: u64 = 3_000;

/// The kinds of recording it hears.
const SOUNDS: &[&str] = &[
    "audio/wav",
    "audio/mpeg",
    "audio/mp4",
    "audio/webm",
    "audio/ogg",
];

/// What a second of sound costs: 1,200 tokens a minute.
const SOUND_TOKENS: u64 = 20;

/// The most sound a call holds, its earlier turns' among it, in thousandths of a second: 64 MiB
/// of it decoded, as its pages say, at the 24,000 samples a second it is taken to decode to,
/// each of two bytes.
const SOUND_IN_ALL: u64 = 64 * 1024 * 1024 / (2 * 24) / 1_000 * 1_000;

/// The most bytes of files a call carries: 50 MB in all, as its pages say, kept to once
/// written as text.
const FILE_BYTES: u64 = 34 * 1024 * 1024;

/// The namespace a plan's request offers its tools in, the form OpenAI's
/// plan route takes them.
pub const PLAN_NAMESPACE: &str = "host";

/// What a message says it is where a model writes it for its person as it
/// works, before its answer.
const COMMENTARY: &str = "commentary";

/// What a request includes so that a reasoning item comes back with its
/// encrypted reasoning: the default where nothing is stored, and still
/// accepted, so a server that returns it only when asked returns it.
pub const REASONING_STATE_INCLUDE: &str = "reasoning.encrypted_content";

/// How a request puts what stays the same first and has it kept: all of it,
/// until its server refuses a part by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Takes {
    /// The policy as a developer message at the front of the input, not as
    /// `instructions`, which newer models read after the input and never keep.
    developer: bool,
    /// Where what is kept ends, as `prompt_cache_breakpoint`: a model before
    /// they were made keeps what it finds unchanged and takes none.
    marks: bool,
    /// A name for requests that begin alike, `prompt_cache_key`, by which a
    /// model that takes no marks finds what it kept.
    key: bool,
    /// A picture inside the result that shows it, not in a message after.
    inside: bool,
    /// A summary of the model's reasoning as it reasons, which OpenAI gives an
    /// organization it has verified alone.
    summary: bool,
    /// Calls held to their tools' schemas where they can be, by leaving `strict`
    /// unsaid.
    held: bool,
    /// A picture looked at closely, as it is, which a model before some takes no
    /// such word for.
    closely: bool,
    /// How many searches of the web a call may make.
    bounded: bool,
    /// What stood on each page a search found, which not every model is asked for.
    passages: bool,
}

impl Takes {
    const ALL: Self = Self {
        developer: true,
        marks: true,
        key: true,
        inside: true,
        summary: true,
        held: true,
        closely: true,
        bounded: true,
        passages: true,
    };

    /// What to send instead of this to a server that refused a request saying
    /// `said`, one that showed a picture inside a result where `showed`;
    /// nothing where it names nothing of it.
    fn without(self, said: &str, showed: bool) -> Option<Self> {
        let names = |word: &str| said.contains(word);
        if self.bounded && names("max_tool_calls") {
            return Some(Self {
                bounded: false,
                ..self
            });
        }
        if self.passages && names("web_search_call.results") {
            return Some(Self {
                passages: false,
                ..self
            });
        }
        // Before a picture's place is judged: it may be named by its place.
        if self.closely && showed && (names(".detail") || names("'original'")) {
            return Some(Self {
                closely: false,
                ..self
            });
        }
        if showed && self.inside && (names("].output") || names("'output'")) {
            return Some(Self {
                inside: false,
                ..self
            });
        }
        if self.summary && (names("reasoning.summary") || names("reasoning summar")) {
            return Some(Self {
                summary: false,
                ..self
            });
        }
        // A server that wants `strict` said.
        if self.held && names("strict") && !names("text.format") && !names("response_format") {
            return Some(Self {
                held: false,
                ..self
            });
        }
        if self.marks && names("prompt_cache_breakpoint") {
            return Some(Self {
                marks: false,
                ..self
            });
        }
        if self.key && names("prompt_cache_key") {
            return Some(Self { key: false, ..self });
        }
        // A server that asks for `instructions`, or knows no such role.
        let unknown_role = [
            "'developer'",
            "\"developer\"",
            "`developer`",
            "developer role",
        ];
        if self.developer
            && (unknown_role.iter().any(|named| names(named))
                || names("nstructions") && names("required"))
        {
            return Some(Self {
                developer: false,
                ..self
            });
        }
        None
    }
}

/// What a call sends of reasoning state, and how it is laid out.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sending {
    /// How what stays the same is put first and kept.
    takes: Takes,
    /// Whether it asks for its answer's and carries earlier answers'.
    carry: bool,
    /// The turn's model calls whose answers' reasoning is left out, the
    /// server having refused it.
    leaving: Vec<u32>,
}

/// What a call was refused for and then sent without.
#[derive(Debug, Clone, Default)]
struct Lost {
    /// How many items of earlier answers' reasoning.
    items: usize,
    /// The model calls that left them, which the turn lets go of.
    responses: Vec<u32>,
    /// Why, in the provider's words.
    why: String,
    /// What its person should know of the deployment for it.
    learned: Option<ServingNote>,
}

/// What to send of a request its server refused as `error` says, where it sent
/// `sending`'s reasoning state, asking for its own where `asked` and carrying
/// an item at each place of the input `placed` gives, left by the model call
/// beside it; and whether that holds for the adapter's life once the call is
/// answered. Nothing where the state could not be the cause. `sent` says what
/// else of it a server may not take.
///
/// `own` says the server is OpenAI's, which knows this state and says which of
/// it it cannot read: that is one answer's, and the rest is still carried. A
/// server of another's may not know it at all, and need not say so.
fn without(
    sending: &Sending,
    asked: bool,
    placed: &[(usize, u32)],
    Sent { showed, summed }: Sent,
    error: &ProviderError,
    own: bool,
) -> Option<(Sending, bool)> {
    // A tool's schema it could not write in its own rules: as it is, then.
    if error.class == ErrorClass::InvalidToolSchema && sending.takes.held {
        let takes = Takes {
            held: false,
            ..sending.takes
        };
        return Some((
            Sending {
                takes,
                ..sending.clone()
            },
            false,
        ));
    }
    if !refused_as_asked(error) {
        return None;
    }
    let param = error.param().unwrap_or_default();
    if let Some(takes) = sending
        .takes
        .without(param, showed)
        .or_else(|| sending.takes.without(&error.message, showed))
        // A server of another's need not say which.
        .or_else(|| {
            (!own && (showed && sending.takes.inside || summed)).then_some(Takes {
                inside: false,
                summary: false,
                ..sending.takes
            })
        })
    {
        return Some((
            Sending {
                takes,
                ..sending.clone()
            },
            false,
        ));
    }
    let none = Sending {
        takes: sending.takes,
        carry: false,
        leaving: Vec::new(),
    };
    if asked && param.starts_with("include") {
        return Some((none, true));
    }
    let unreadable = error.provider_code.as_deref() == Some("invalid_encrypted_content");
    let of_state = unreadable
        || own
            && !param.starts_with("reasoning")
            && ["reasoning", "encrypted"]
                .iter()
                .any(|word| error.message.contains(word));
    if of_state && !placed.is_empty() {
        let named = param
            .strip_prefix("input[")
            .and_then(|rest| rest.split_once(']'))
            .and_then(|(at, _)| at.parse::<usize>().ok())
            .and_then(|at| placed.iter().find(|(place, _)| *place == at));
        let mut leaving = sending.leaving.clone();
        match named {
            Some((_, response)) => leaving.push(*response),
            None => leaving.extend(placed.iter().map(|(_, response)| *response)),
        }
        leaving.sort_unstable();
        leaving.dedup();
        return Some((
            Sending {
                takes: sending.takes,
                carry: true,
                leaving,
            },
            false,
        ));
    }
    (!own && (asked || !placed.is_empty())).then_some((none, true))
}

/// What a call sent beside reasoning state that a server may not take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Sent {
    /// A picture inside a result.
    showed: bool,
    /// That it be shown a summary of its model's reasoning.
    summed: bool,
}

/// A call's body, rendered, and what it says of reasoning state.
struct Rendering {
    body: Value,
    /// The rendered tool names, back to the catalogue's.
    names: HashMap<String, String>,
    /// Whether the answer's reasoning is kept for the turn's next call.
    keep: bool,
    /// How many items of earlier answers' reasoning it carries.
    carried: usize,
    /// What those take of the window, as each state counts itself.
    carried_tokens: u64,
    /// The id of each item it carries, with which of the turn's model calls
    /// left it: what a withheld item the provider reports is read against.
    carried_ids: Vec<(String, u32)>,
    /// Where in the input each item it carries is, with which of the turn's
    /// model calls left it: what a refusal naming one is read against.
    placed: Vec<(usize, u32)>,
    /// Whether it asks for the answer's reasoning state.
    asked: bool,
    /// Whether its request keeps reasoning and its server refused the
    /// state, so it asks for none.
    refused: bool,
    /// What else of it a server may not take.
    sent: Sent,
    /// What the call was refused for before it was sent so.
    lost: Lost,
    /// Whether its server may give its model's reasoning unsealed.
    open: bool,
}

/// What the reading of an answer keeps of its reasoning, and what the call
/// carried of earlier answers'.
#[derive(Debug, Clone)]
struct Kept {
    keep: bool,
    carried: usize,
    carried_ids: Vec<(String, u32)>,
    refused: bool,
    lost: Lost,
    /// Whether its server may give its model's reasoning unsealed.
    open: bool,
}

impl From<&Rendering> for Kept {
    fn from(rendering: &Rendering) -> Self {
        Self {
            keep: rendering.keep,
            carried: rendering.carried,
            carried_ids: rendering.carried_ids.clone(),
            refused: rendering.refused,
            open: rendering.open,
            lost: rendering.lost.clone(),
        }
    }
}

/// One configured Responses deployment, as the operator declared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenaiDeployment {
    /// The model name the API is asked for. Never a default of this crate's.
    pub model: String,
    /// The Responses endpoint.
    pub endpoint: String,
    /// What the operator declares the model can do (a claim until the provider
    /// contract suite proves it).
    pub constraints: ModelConstraints,
    /// The credential the deployment uses.
    pub binding: CredentialBinding,
    /// How long one call may take.
    pub timeout: Duration,
}

/// The Responses adapter.
///
/// `Debug` is written by hand: it shows the deployment and nothing of the
/// resolver, so no credential source can leak material through a log line
/// about the adapter.
pub struct OpenaiAdapter {
    deployment: OpenaiDeployment,
    access: Access,
    transport: Arc<dyn HttpTransport>,
    inflight: Arc<Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>>,
    bounds: crate::sse::StreamBounds,
    /// Whether its server does not know reasoning state, so it asks for none
    /// and sends none for the rest of its life.
    refuses_state: AtomicBool,
    cache: PromptCache,
    shown: ThinkingShown,
    /// What of a request's layout its server takes, as far as it has refused
    /// any.
    takes: Mutex<Takes>,
    /// The schemas its server refused.
    refused: fitting::Refused,
    /// What its server was found to take of files.
    files: crate::files::Refusals,
    /// How it asks to be served.
    asks: crate::serving::Asks,
    /// Whether its server counts a prompt it is asked to.
    counts: AtomicBool,
    /// How a turn's calls are made, and whether they go as requests for now.
    connection: Connection,
    rests: crate::connection::Rests,
    /// What is a compatible server's own, where it is one's.
    server: Option<Server>,
    /// Whether it is paid for by a person's plan.
    plan: bool,
}

/// What a server of a person's own that speaks this API has beside OpenAI's.
struct Server {
    /// Where its calls may connect.
    reach: Reach,
    /// Fields its operator has every request carry.
    request: serde_json::Map<String, Value>,
}

impl std::fmt::Debug for OpenaiAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenaiAdapter")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl OpenaiAdapter {
    /// An adapter for `deployment`, resolving its credential through
    /// `resolver` and sending through `transport`.
    #[must_use]
    pub fn new(
        deployment: OpenaiDeployment,
        resolver: Arc<dyn CredentialResolver>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self::reached_by(deployment, Access::key(resolver), transport)
    }

    /// An adapter for `deployment`, `access` saying who calls.
    #[must_use]
    pub fn reached_by(
        deployment: OpenaiDeployment,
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
            cache: PromptCache::default(),
            shown: ThinkingShown::default(),
            takes: Mutex::new(Takes::ALL),
            refused: fitting::Refused::default(),
            files: crate::files::Refusals::default(),
            asks: crate::serving::Asks::default(),
            counts: AtomicBool::new(true),
            connection: Connection::Auto,
            rests: crate::connection::Rests::default(),
            server: None,
            plan: false,
        }
    }

    /// An adapter for `deployment`, a compatible server that serves this API: the same
    /// calls, with only what any such server is known to take. The policy goes as
    /// `instructions`, nothing is asked of a prompt cache it does not say it has, and a
    /// model's reasoning is kept as its server gives it, sealed or not.
    #[must_use]
    pub fn on_a_server(
        deployment: crate::compatible::CompatibleDeployment,
        access: Access,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        let crate::compatible::CompatibleDeployment {
            model,
            endpoint,
            constraints,
            binding,
            timeout,
            reach,
            request,
        } = deployment;
        let binding = binding.unwrap_or_else(|| CredentialBinding {
            id: oath_core::ids::CredentialBindingId::generate(),
            name: "none".to_owned(),
            kind: crate::credential::CredentialKind::ApiKey,
            provider: String::new(),
            sources: Vec::new(),
        });
        let deployment = OpenaiDeployment {
            model,
            endpoint,
            constraints,
            binding,
            timeout,
        };
        Self {
            takes: Mutex::new(Takes {
                developer: false,
                marks: false,
                key: false,
                summary: false,
                ..Takes::ALL
            }),
            server: Some(Server { reach, request }),
            asks: crate::serving::Asks::default().at_one_speed(true),
            ..Self::reached_by(deployment, access, transport)
        }
    }

    /// Where a call of its may connect.
    fn reach(&self) -> Reach {
        self.server
            .as_ref()
            .map_or(Reach::Anywhere, |server| server.reach)
    }

    /// An adapter for `deployment` served on a person's ChatGPT plan, its
    /// access from `plan`. The request is the plan route's: streamed, with no
    /// output limit or sampling parameter, its tools in one namespace.
    #[must_use]
    pub fn on_plan(
        deployment: OpenaiDeployment,
        plan: Arc<dyn TokenSource>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            // The plan's route documents no way to ask.
            counts: AtomicBool::new(false),
            plan: true,
            ..Self::reached_by(deployment, Access::tokens(plan), transport)
        }
    }

    /// Whether it is served on a person's plan, the one access OpenAI's
    /// deployments have that is renewed.
    #[must_use]
    pub const fn on_a_plan(&self) -> bool {
        self.plan
    }

    /// The same adapter, asking to be served as `serving` says: a deployment's `speed` and
    /// the settings beside it.
    #[must_use]
    pub fn served_as(mut self, serving: crate::serving::Serving) -> Self {
        self.asks = crate::serving::Asks::of(serving).at_one_speed(self.server.is_some());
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

    /// The same adapter, a turn's calls made as `connection` says: a
    /// deployment's `connection`.
    #[must_use]
    pub const fn connecting(mut self, connection: Connection) -> Self {
        self.connection = connection;
        self
    }

    /// Whether a turn's calls are made over one connection: at OpenAI's own
    /// addresses, or where its person says so.
    fn keeps_a_connection(&self) -> bool {
        match self.connection {
            Connection::Http => false,
            Connection::Websocket => true,
            Connection::Auto => {
                let host = self.deployment.endpoint.strip_prefix("https://");
                host.and_then(|rest| rest.split(['/', ':']).next())
                    .is_some_and(|host| {
                        host == "api.openai.com"
                            || host.ends_with(".api.openai.com")
                            || host == "chatgpt.com"
                    })
            }
        }
    }

    /// The same adapter, asking its provider for a summary of its model's
    /// reasoning as `shown` says: a deployment's `thinking_shown`.
    #[must_use]
    pub const fn with_thinking_shown(mut self, shown: ThinkingShown) -> Self {
        self.shown = shown;
        self
    }

    /// How its calls are paid for.
    fn paid(&self) -> Paid {
        if self.on_a_plan() {
            return Paid::Plan;
        }
        let host = self.deployment.endpoint.strip_prefix("https://");
        Paid::Key {
            regional: host
                .and_then(|rest| rest.split('/').next())
                .is_some_and(|host| host != "api.openai.com" && host.ends_with(".api.openai.com")),
        }
    }

    /// The deployment it serves.
    #[must_use]
    pub const fn deployment(&self) -> &OpenaiDeployment {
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
        let prepared = crate::scale::prepare_here(request, self.image_target());
        self.render_with(request, Images::Sent(&prepared), &self.sending(request))
            .map(|rendering| (rendering.body, rendering.names))
    }

    /// What `request` sends on this adapter: its layout as far as its server
    /// takes it, and all of its reasoning state where it keeps any, unless the
    /// server does not know it.
    fn sending(&self, request: &InferenceRequest) -> Sending {
        Sending {
            takes: *self
                .takes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            carry: request.keeps_reasoning && !self.refuses_state.load(Ordering::Relaxed),
            leaving: Vec::new(),
        }
    }

    /// Whether the server is OpenAI's own, which knows everything this adapter
    /// sends.
    fn own(&self) -> bool {
        self.on_a_plan() || self.deployment.endpoint == DEFAULT_ENDPOINT
    }

    /// What a call's images are scaled to: the native edge its model
    /// declares, and the most of one this API takes, which documents no bound
    /// on many.
    fn image_target(&self) -> crate::scale::Target {
        crate::scale::Target {
            squares: Some(IMAGE_SQUARES),
            ..crate::scale::target_for(&self.deployment.constraints, None)
        }
    }

    /// As [`Self::render`], its images written as their call prepared them
    /// or, to be measured, left empty, and reasoning state asked for and
    /// carried as `sending` says. A request it cannot render is never sent.
    fn render_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        sending: &Sending,
    ) -> Result<Rendering, ProviderError> {
        self.rendered_with(request, images, sending)
            .map_err(ProviderError::not_sent)
    }

    /// [`Self::render_with`]'s rendering, its failures not yet marked.
    fn rendered_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        sending: &Sending,
    ) -> Result<Rendering, ProviderError> {
        let carry = sending.carry;
        let mut rendered = split(
            request,
            &self.deployment.constraints,
            images,
            Pairing::Native,
        )?;
        if !sending.takes.closely {
            rendered = rendered.seen_plainly();
        }
        let Rendered {
            system,
            user,
            stable_end,
            pairs,
            words,
            mut after,
        } = rendered;
        let (tools, names) = tool_names(request)?;
        let constraints = &self.deployment.constraints;
        if let Some(server) = &self.server {
            server.can(request, constraints)?;
        }
        let max_output_tokens = request
            .max_output_tokens
            .unwrap_or(constraints.output_limit)
            .min(constraints.output_limit);
        let plan = self.on_a_plan();

        // An image is an `input_image` part of the user input after the
        // text of the result that showed it, as a data URL, as the
        // Responses API documents one; the plan route takes the same input.
        //
        // The policy is a developer message before it, and the stable
        // fragments end a block of their own: each is marked as where what is
        // kept ends, kept for longer where the deployment's person asked for
        // it. The API marks the end of the newest message itself.
        let takes = sending.takes;
        let marks = takes.marks && self.cache.marks();
        let lasting = self.cache.lasts(request.watched, false);
        let mark = |mut part: Value| {
            if marks {
                part["prompt_cache_breakpoint"] = if lasting {
                    json!({ "mode": "explicit", "ttl": "12h" })
                } else {
                    json!({ "mode": "explicit" })
                };
            }
            part
        };
        let system = system.join("\n\n");
        let mut content: Vec<Value> = Vec::new();
        for (index, part) in user.into_iter().enumerate() {
            let at = stable_end.filter(|end| end.part == index).map(|end| end.at);
            match (part, at) {
                (Part::Text(text), Some(Some(cut))) if cut < text.len() => {
                    let (stable, rest) = text.split_at(cut);
                    content.push(mark(json!({ "type": "input_text", "text": stable })));
                    content.push(json!({ "type": "input_text", "text": rest }));
                }
                (part @ Part::Text(_), Some(_)) => content.push(mark(input_part(part))),
                (part, _) => content.push(input_part(part)),
            }
        }
        let mut input = Vec::new();
        if takes.developer && !system.is_empty() {
            input.push(json!({
                "type": "message",
                "role": "developer",
                "content": [mark(json!({ "type": "input_text", "text": system }))],
            }));
        }
        input.push(json!({
            "type": "message",
            "role": "user",
            "content": content,
        }));
        // The turn's calls, each answer's in order and then what each
        // returned, as the API's own items. Written by the host from its
        // record, no item's `id`; on the plan route, in the namespace its tools
        // are offered in. An image a result carries follows that answer's
        // outputs in a user message, after a line naming its call.
        //
        // Before each call, the reasoning that led to it, as the provider
        // gave it, where the turn kept that answer's and the answer's calls
        // here are the calls it made, every one, each answer's calls then
        // sent in the order the model made them: opaque state the host holds in
        // memory for the turn alone. Measured, each is counted by its tokens,
        // never by its encrypted text. An answer whose reasoning is carried has
        // its calls in the model's order, its reasoning sent or left out for
        // room, so what precedes a later answer's items does not turn on it
        // (there).
        let (mut carried, mut carried_tokens) = (0, 0);
        let (mut carried_ids, mut placed) = (Vec::new(), Vec::new());
        let mut showed = false;
        for made in exchanges(&pairs, &after) {
            let answer = made.pairs;
            let names: Vec<&str> = answer.iter().map(|pair| pair.name.as_str()).collect();
            // The answer's calls in the order the model made them, where its
            // reasoning is carried; otherwise as compiled.
            let ordered = carry
                .then_some(made.response)
                .and_then(|response| request.carried_for(response))
                .and_then(|kept| kept.state.order(&names).map(|order| (kept, order)));
            let order: Vec<usize> = ordered
                .as_ref()
                .map_or_else(|| (0..answer.len()).collect(), |(_, order)| order.clone());
            let carrying = ordered
                .filter(|(kept, _)| kept.fits && !sending.leaving.contains(&kept.response))
                .map(|(kept, order)| {
                    carried += kept.state.len();
                    carried_tokens += kept.state.tokens();
                    carried_ids.extend(kept.state.items().filter_map(|item| {
                        item["id"].as_str().map(|id| (id.to_owned(), kept.response))
                    }));
                    (kept, order)
                });
            // What the model wrote beside its calls, where what is carried does
            // not hold it in its place.
            let mut said = words
                .get(&made.response)
                .filter(|_| {
                    carrying
                        .as_ref()
                        .is_none_or(|(kept, _)| !kept.state.holds_words())
                })
                .map(|text| assistant_said(text, None));
            for (position, &at) in order.iter().enumerate() {
                let pair = &answer[at];
                for (item, response) in carrying
                    .iter()
                    .flat_map(|(kept, _)| kept.state.before(position).map(|i| (i, kept.response)))
                {
                    placed.push((input.len(), response));
                    input.push(as_carried(item, images));
                }
                input.extend(said.take());
                let mut call = json!({
                    "type": "function_call",
                    "call_id": pair.call_id,
                    "name": pair.name,
                    "arguments": pair.arguments,
                });
                if plan {
                    call["namespace"] = Value::String(PLAN_NAMESPACE.to_owned());
                }
                input.push(call);
            }
            // One that made no call: its reasoning, and then its words.
            if order.is_empty() {
                for (item, response) in carrying
                    .iter()
                    .flat_map(|(kept, _)| kept.state.items().map(|i| (i, kept.response)))
                {
                    placed.push((input.len(), response));
                    input.push(as_carried(item, images));
                }
                input.extend(said.take());
            }
            let mut shown: Vec<Value> = Vec::new();
            for pair in order.iter().map(|&at| &answer[at]) {
                // Sound stands in a message alone, by the API's own list of what a call's
                // output may hold.
                let heard = pair.images.iter().any(|part| {
                    matches!(part, Part::File { whole, .. } if whole.essence.starts_with("audio/"))
                });
                let inside = takes.inside && !pair.images.is_empty() && !heard;
                showed |= inside;
                let output = if inside {
                    std::iter::once(json!({ "type": "input_text", "text": pair.output }))
                        .chain(pair.images.iter().map(input_part_ref))
                        .collect()
                } else {
                    Value::String(pair.output.clone())
                };
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": pair.call_id,
                    "output": output,
                }));
                if inside {
                    continue;
                }
                if !pair.images.is_empty() {
                    shown.push(json!({
                        "type": "input_text",
                        "text": format!("What call {} showed:", pair.call_id),
                    }));
                }
                shown.extend(pair.images.iter().map(input_part_ref));
            }
            // What came since, in the same message where there is one.
            shown.extend(
                after
                    .remove(&made.response)
                    .into_iter()
                    .flatten()
                    .map(input_part),
            );
            if !shown.is_empty() {
                input.push(json!({ "type": "message", "role": "user", "content": shown }));
            }
        }
        let mut body = json!({
            "model": self.deployment.model,
            "input": input,
            // Nothing of a call is kept at the provider, so a later call never
            // depends on it.
            "store": false,
        });
        if plan {
            // The plan route takes no output limit and is always streamed: a
            // turn's output ceiling holds it only once the call reports what it
            // used.
            body["stream"] = Value::Bool(true);
        } else {
            body["max_output_tokens"] = json!(max_output_tokens);
        }
        if !takes.developer && !system.is_empty() {
            body["instructions"] = Value::String(system.clone());
        }
        // One server of many holds what was kept, and requests named alike are
        // sent to the same: those that begin alike.
        if takes.key && self.cache.marks() && !system.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(&system);
            for (rendered, _) in &tools {
                hasher.update([0]);
                hasher.update(rendered);
            }
            let named = hasher.finalize();
            body["prompt_cache_key"] = json!(format!(
                "oath-{}",
                named[..12]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ));
        }
        if !tools.is_empty() {
            let functions: Vec<Value> = tools
                .into_iter()
                .map(|(rendered, tool)| {
                    let (description, parameters) = fitting::told(&tool);
                    let mut function = json!({
                        "type": "function",
                        "name": rendered,
                        "description": description,
                        "parameters": parameters,
                    });
                    // Left unsaid, OpenAI holds a call to its tool's schema where
                    // it can write it in strict mode's rules, and goes without
                    // where it cannot; a field left out may then come as null. The
                    // host validates a call's arguments whichever way they came.
                    if !takes.held {
                        function["strict"] = Value::Bool(false);
                    }
                    function
                })
                .collect();
            body["tools"] = if plan {
                json!([{
                    "type": "namespace",
                    "name": PLAN_NAMESPACE,
                    "description": "The host's tools.",
                    "tools": functions,
                }])
            } else {
                Value::Array(functions)
            };
        }
        // A provider-native control, never an instruction. Each level is one of
        // the API's own efforts, so none is approximated: a model without one
        // refuses it, which is how a probe finds the levels it has.
        let effort = match request.reasoning {
            // A model that reasons is told not to, rather than left to its
            // own default.
            ReasoningIntensity::Off if request.reasons_by_default => Some("none"),
            ReasoningIntensity::Off => None,
            ReasoningIntensity::Minimal => Some("minimal"),
            ReasoningIntensity::Low => Some("low"),
            ReasoningIntensity::Medium => Some("medium"),
            ReasoningIntensity::High => Some("high"),
            ReasoningIntensity::Xhigh => Some("xhigh"),
            ReasoningIntensity::Max => Some("max"),
        };
        let reasons = effort.is_some_and(|effort| effort != "none");
        // Shown to a person who watches, and kept nowhere.
        let summed =
            reasons && takes.summary && request.watched && self.shown != ThinkingShown::Off;
        if let Some(effort) = effort {
            body["reasoning"] = json!({ "effort": effort });
            if summed {
                body["reasoning"]["summary"] = json!("auto");
            }
        }
        // The answer's reasoning, asked for where it is kept and the model
        // reasons.
        let asked = carry && reasons;
        if asked {
            body["include"] = json!([REASONING_STATE_INCLUDE]);
        }
        if let Some(schema) = &request.output_schema {
            let fitted = self
                .natively_represents(schema)
                .then(|| fitting::fitted(schema, &fitting::OPENAI))
                .flatten();
            let Some(schema) = fitted else {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "the output schema uses a feature this provider cannot constrain to",
                ));
            };
            body["text"] = json!({
                "format": {
                    "type": "json_schema",
                    "name": SCHEMA_NAME,
                    "schema": schema,
                    "strict": true,
                }
            });
        }
        if let Some(searching) = &request.searching {
            searching.openai(&mut body, takes.bounded, takes.passages);
        }
        if let (Some(server), Some(own)) = (&self.server, body.as_object_mut()) {
            own.extend(server.request.clone());
        }
        Ok(Rendering {
            body,
            names,
            keep: carry,
            carried,
            carried_tokens,
            carried_ids,
            placed,
            sent: Sent { showed, summed },
            asked,
            // A request keeping reasoning is rendered without it only once
            // its server refused it.
            refused: request.keeps_reasoning && !carry,
            open: self.server.is_some(),
            lost: Lost::default(),
        })
    }

    /// `body` as it is sent to `url`, but for who is calling.
    fn call<'a>(
        &'a self,
        url: &'a str,
        body: &Value,
        request: &InferenceRequest,
    ) -> Result<Call<'a>, ProviderError> {
        Ok(Call {
            binding: Some(&self.deployment.binding),
            url,
            headers: vec![(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body: serde_json::to_vec(body).map_err(|e| {
                ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
            })?,
            timeout: self.asks.given(request, self.deployment.timeout),
            reach: reach(self.reach(), request),
            key_in: match crate::places::cloud(&self.deployment.endpoint) {
                Some(crate::places::Cloud::Azure) => KeyIn::Header("api-key"),
                _ => KeyIn::Bearer,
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
        let at_less = || self.answered_as_served(request, streamed);
        if let Some(answered) = self.asks.at_less(request, at_less).await {
            self.asks.over(request);
            return answered;
        }
        let request = &*self.asks.at_the_ordinary_price(request);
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

    /// `request` answered, whole or `streamed`, sent again without the
    /// reasoning state its server refuses it for. Each time it is sent with
    /// less, so it ends.
    async fn answered_with_files(
        &self,
        request: &InferenceRequest,
        streamed: bool,
    ) -> Result<Answered, ProviderError> {
        let prepared = crate::scale::prepare_off_executor(request, self.image_target()).await?;
        let mut sending = self.sending(request);
        let (mut unknown, mut lost) = (false, Lost::default());
        loop {
            let mut rendering = self.render_with(request, Images::Sent(&prepared), &sending)?;
            rendering.lost = lost.clone();
            let wire = crate::serving::Wire::Openai;
            self.asks.put(request, &mut rendering.body, wire);
            rendering.lost.learned = rendering
                .lost
                .learned
                .or_else(|| self.asks.learned(request));
            let (asked, placed) = (rendering.asked, rendering.placed.clone());
            let beside = rendering.sent;
            let sent = if streamed {
                self.open(request.clone(), rendering)
                    .await
                    .map(Answered::Streamed)
            } else {
                self.post(request, rendering)
                    .await
                    .map(|result| Answered::Whole(Box::new(result)))
            };
            let error = match sent {
                Ok(answered) => {
                    // What it was answered without is what its server refused.
                    if unknown {
                        self.refuses_state.store(true, Ordering::Relaxed);
                    }
                    *self
                        .takes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = sending.takes;
                    return Ok(answered);
                }
                Err(error) => error,
            };
            // A file its results may not hold may stand after them; one it takes nowhere
            // is left out.
            if let Some(refuses) = crate::files::refuses_one(request, &error) {
                if refuses == crate::files::Refuses::AnySuch
                    && beside.showed
                    && sending.takes.inside
                {
                    sending.takes.inside = false;
                    continue;
                }
                return Err(error);
            }
            let Some((less, for_life)) =
                without(&sending, asked, &placed, beside, &error, self.own())
            else {
                return Err(self.refused.noting(request.output_schema.as_ref(), error));
            };
            if for_life {
                unknown = true;
                lost.learned = Some(ServingNote::ReasoningNotCarried);
            }
            let left: Vec<u32> = placed
                .iter()
                .map(|(_, response)| *response)
                .filter(|response| !less.carry || less.leaving.contains(response))
                .collect();
            if !left.is_empty() {
                lost.items += left.len();
                lost.responses.extend(left);
                lost.responses.sort_unstable();
                lost.responses.dedup();
                lost.why.clone_from(&error.message);
            }
            sending = less;
        }
    }

    /// Send `rendering`, `request`'s body, unstreamed.
    async fn post(
        &self,
        request: &InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceResult, ProviderError> {
        let kept = Kept::from(&rendering);
        let Rendering { body, names, .. } = rendering;
        let call = self.call(&self.deployment.endpoint, &body, request)?;
        let response = self.access.send(self.transport.as_ref(), call).await?;
        reached_through(
            &response,
            normalize(
                request,
                &response,
                &names,
                request.output_schema.is_some(),
                self.paid(),
                &kept,
            ),
        )
    }
}

impl Server {
    /// Whether what `request` asks is within what the server's operator declared it can do.
    fn can(
        &self,
        request: &InferenceRequest,
        constraints: &ModelConstraints,
    ) -> Result<(), ProviderError> {
        let undeclared = if !request.tools.is_empty() && !constraints.supports_tools {
            "tool calls".to_owned()
        } else if request.reasoning != ReasoningIntensity::Off
            && !constraints.supported_reasoning.contains(&request.reasoning)
        {
            format!("reasoning level {:?}", request.reasoning)
        } else {
            return Ok(());
        };
        Err(ProviderError::new(
            ErrorClass::UnsupportedParameter,
            format!("this deployment does not declare {undeclared}"),
        ))
    }
}

/// What a reasoning item says where its server does not seal it.
fn open_reasoning(item: &Value) -> String {
    item["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|part| part["text"].as_str())
        .collect()
}

/// A plan route's code, normalized, and what a person is told of it; `None` for
/// a code that is not the plan route's.
fn plan_error(code: &str) -> Option<(ErrorClass, &'static str)> {
    Some(match code {
        "subscription_sharing_usage_limit_exceeded" => (
            ErrorClass::UsageLimit,
            "the ChatGPT plan's usage limit was reached; manage usage at \
             https://chatgpt.com/settings/usage",
        ),
        "subscription_sharing_user_not_eligible" => (
            ErrorClass::Authorization,
            "ChatGPT plan use is not available to this account or workspace",
        ),
        "subscription_sharing_route_not_supported" => (
            ErrorClass::Authorization,
            "the ChatGPT plan does not serve this request's route",
        ),
        "chatpass_v2_scope_not_authorized" | "chatpass_v2_invalid_authorization_context" => (
            ErrorClass::Authorization,
            "the account's grant does not allow this; sign in again with `oath model login`",
        ),
        "subscription_sharing_invalid_user" => (
            ErrorClass::Authentication,
            "the ChatGPT account could not be validated; sign in again with `oath model login`",
        ),
        "subscription_sharing_usage_unavailable" | "subscription_sharing_user_unavailable" => (
            ErrorClass::Overloaded,
            "the ChatGPT plan's usage could not be checked now",
        ),
        "subscription_sharing_unsupported_capability" => (
            ErrorClass::UnsupportedParameter,
            "the ChatGPT plan does not support part of this request",
        ),
        _ => return None,
    })
}

/// Turn a response into a normalized result or a normalized error.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    names: &HashMap<String, String>,
    schema_requested: bool,
    paid: Paid,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("x-request-id").map(str::to_owned);
    if response.status != 200 {
        return Err(error_from(response, request_id));
    }
    let body: Value = serde_json::from_slice(&response.body)
        .map_err(|e| crate::error::not_json(response, request_id.as_deref(), &e))?;

    // Read first: a 200 response this adapter refuses was still billed, and
    // the refusal carries what it cost, the whole of it, since the response
    // arrived whole.
    let usage = usage_of(&body, paid);
    normalize_answer(
        request,
        &body,
        names,
        schema_requested,
        request_id,
        usage,
        kept,
    )
    .map_err(|error| error.with_usage(usage).reported())
}

/// How a call is paid for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Paid {
    /// By the plan its person has.
    Plan,
    /// By the token.
    Key {
        /// Whether its endpoint keeps the work to one region, at a tenth more.
        regional: bool,
    },
}

/// The usage `response` reports, in [`Usage`]'s terms: input read from a cache
/// and written to it apart from the rest, which the provider counts within it,
/// and reasoning within output, as the provider bills it.
///
/// The tier it says served the call prices it: `flex` at half, `priority` at
/// twice, and `ultrafast` at six times, the most that costs of any model, so
/// that no ceiling counts less than was spent.
///
/// On a plan, the call costs nothing per token and says so: zero, told, its
/// source the plan.
fn usage_of(response: &Value, paid: Paid) -> Usage {
    let usage = &response["usage"];
    let input = usage["input_tokens"].as_u64().unwrap_or(0);
    let details = &usage["input_tokens_details"];
    let cached = details["cached_tokens"].as_u64();
    let written = details["cache_write_tokens"].as_u64();
    let lasting = details["cache_write_tokens_details"]["ttl_12h_tokens"].as_u64();
    let plan = paid == Paid::Plan;
    let tier = match response["service_tier"].as_str() {
        Some("flex") => 50,
        Some("priority" | "fast") => 200,
        Some("ultrafast") => 600,
        _ => 100,
    };
    let percent =
        tier * if paid == (Paid::Key { regional: true }) {
            110
        } else {
            100
        } / 100;
    Usage {
        input_tokens: input
            .saturating_sub(cached.unwrap_or(0))
            .saturating_sub(written.unwrap_or(0)),
        output_tokens: usage["output_tokens"].as_u64().unwrap_or(0),
        reasoning_tokens: None,
        thinking_tokens: usage["output_tokens_details"]["reasoning_tokens"].as_u64(),
        cached_input_tokens: cached,
        cache_write_tokens: written,
        lasting_cache_write_tokens: lasting,
        sound_millis: None,
        price_percent: (!plan && percent != 100).then_some(percent),
        cost_micros: plan.then_some(0),
        provider_reported: true,
        cost_source: plan.then_some(oath_core::inference::CostSource::Plan),
        searches: searches_of(response),
    }
}

/// How many searches of the web `response` is billed for, as it says, or else as many as it
/// shows it made: opening a page it found, or looking for words in one, is none.
fn searches_of(response: &Value) -> Option<u32> {
    response["tool_usage"]["web_search"]["num_requests"]
        .as_u64()
        .or_else(|| {
            let output = response["output"].as_array()?;
            let made = output.iter().filter(|item| {
                item["type"] == "web_search_call" && item["action"]["type"] == "search"
            });
            Some(made.count() as u64)
        })
        .filter(|made| *made > 0)
        .map(|made| u32::try_from(made).unwrap_or(u32::MAX))
}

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
    match body["status"].as_str().unwrap_or_default() {
        "completed" | "incomplete" => {}
        "failed" => return Err(failed(&body["error"], None)),
        other => {
            return Err(ProviderError::new(
                ErrorClass::Unknown,
                format!("the response's status is {other:?}, which no request here asks for"),
            ));
        }
    }

    let mut texts: Vec<String> = Vec::new();
    let mut calls: Vec<ToolCall> = Vec::new();
    // Which calls carried no arguments at all, in `calls`' order.
    let mut absent: Vec<bool> = Vec::new();
    let mut unfinished = false;
    let mut refusals: Vec<String> = Vec::new();
    let mut progress: Vec<InferenceOutputItem> = Vec::new();
    // The reasoning items kept, each with the position of the call it came
    // right before, and those not yet followed by one.
    let mut reasoning: Vec<(usize, Value)> = Vec::new();
    let mut pending: Vec<Value> = Vec::new();
    // What the answer's reasoning was, where none of it is kept, for the
    // reason the result gives.
    let (mut reasoned, mut encrypted) = (false, false);
    for item in body["output"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        match item["type"].as_str().unwrap_or_default() {
            // What the model writes for its person as it works is no part of
            // its answer. Where a call follows it, it goes back in its place,
            // said to be what it is.
            "message" if item["phase"] == COMMENTARY => {
                let said: String = item["content"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|part| part["text"].as_str())
                    .collect();
                if !said.trim().is_empty() {
                    if kept.keep {
                        pending.push(assistant_said(&said, Some(COMMENTARY)));
                    }
                    progress.push(InferenceOutputItem::Progress {
                        text: said.trim().to_owned(),
                    });
                }
            }
            "message" => {
                let before = texts.len();
                for part in item["content"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    match part["type"].as_str().unwrap_or_default() {
                        "output_text" => {
                            texts.push(part["text"].as_str().unwrap_or_default().to_owned());
                        }
                        "refusal" => {
                            refusals.push(bounded(part["refusal"].as_str().unwrap_or_default()));
                        }
                        other => {
                            return Err(ProviderError::new(
                                ErrorClass::Unknown,
                                format!("unexpected message content {other:?}"),
                            ));
                        }
                    }
                }
                // Before the call that follows it, where one does.
                let said = texts[before..].concat();
                if kept.keep && !said.is_empty() {
                    pending.push(assistant_said(&said, item["phase"].as_str()));
                }
            }
            "function_call" => {
                // A call the provider has not marked completed may have been
                // cut anywhere.
                if item["status"]
                    .as_str()
                    .is_some_and(|status| status != "completed")
                {
                    unfinished = true;
                }
                let rendered = item["name"].as_str().unwrap_or_default();
                // A plan's tools are offered in one namespace; a call in any
                // other was not offered.
                if item
                    .get("namespace")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n != PLAN_NAMESPACE)
                {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!(
                            "the model called {rendered:?} in a namespace that was not offered"
                        ),
                    ));
                }
                let Some(name) = names.get(rendered) else {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!("the model called {rendered:?}, which was not offered"),
                    ));
                };
                let position = calls.len();
                reasoning.extend(pending.drain(..).map(|item| (position, item)));
                calls.push(ToolCall {
                    call_id: item["call_id"].as_str().unwrap_or_default().to_owned(),
                    name: name.clone(),
                    // The provider sends a call's arguments as a JSON string;
                    // empty ones are given `{}` below, once the finish says
                    // the call was finished, and absent ones never are.
                    arguments: item["arguments"].as_str().unwrap_or_default().to_owned(),
                });
                absent.push(item["arguments"].is_null());
            }
            // Private reasoning is not persisted and never becomes an output
            // item. Its encrypted form is kept, where the request keeps it, as
            // opaque state for the turn's next call alone.
            "reasoning" => {
                reasoned = true;
                let sealed = item["encrypted_content"]
                    .as_str()
                    .is_some_and(|content| !content.is_empty());
                // A server of open models gives it as it is, and reads it back so.
                let open = kept.open && !open_reasoning(item).is_empty();
                encrypted |= sealed || open;
                if kept.keep && (sealed || open) {
                    pending.push(item.clone());
                }
            }
            // Read together, below.
            "web_search_call" if request.searching.is_some() => {}
            other => {
                return Err(ProviderError::new(
                    ErrorClass::Unknown,
                    format!("unexpected output item {other:?}"),
                ));
            }
        }
    }

    let finish_reason = match body["incomplete_details"]["reason"].as_str() {
        None if !refusals.is_empty() => FinishReason::Refusal,
        // A call the provider has not finished is never taken for one it has.
        None if unfinished => FinishReason::Unknown,
        None if !calls.is_empty() => FinishReason::ToolCall,
        None => FinishReason::Stop,
        Some("max_output_tokens") => FinishReason::Length,
        Some("content_filter") => FinishReason::ContentFilter,
        Some(_) => FinishReason::Unknown,
    };
    // A refusal, or an answer the provider's filter stopped, is the whole of its
    // answer.
    let declined = match finish_reason {
        FinishReason::Refusal => Some(refusals.join(" ")),
        FinishReason::ContentFilter => {
            Some("the provider's content filter stopped the answer".to_owned())
        }
        _ => None,
    };
    if let Some(message) = declined {
        return Ok(InferenceResult::declined(
            request.invocation_id,
            finish_reason,
            message,
            None,
            usage,
        )
        .identified(request_id, body["id"].as_str()));
    }
    if matches!(finish_reason, FinishReason::Stop | FinishReason::ToolCall) {
        for (call, absent) in calls.iter_mut().zip(&absent) {
            if !absent && call.arguments.trim().is_empty() {
                "{}".clone_into(&mut call.arguments);
            }
        }
    }

    // A field left out may have come as null.
    for call in &mut calls {
        if let Some(tool) = request.tools.iter().find(|tool| tool.name == call.name) {
            let given = std::mem::take(&mut call.arguments);
            call.arguments = fitting::arguments_given(given, &tool.input_schema);
        }
    }

    // One that makes no call may still be gone on from, by what its person says next.
    if calls.is_empty() {
        reasoning.extend(pending.drain(..).map(|item| (0, item)));
    }
    // Words with no reasoning or commentary among them are the host's to send.
    if !reasoning
        .iter()
        .any(|(_, item)| item["type"] != "message" || item["phase"] == COMMENTARY)
    {
        reasoning.clear();
    }
    // Its size is what the provider counted of the answer's reasoning, or,
    // where it said nothing, its encrypted text as text is estimated.
    let counted = body["usage"]["output_tokens_details"]["reasoning_tokens"].as_u64();
    let tokens = counted.unwrap_or_else(|| {
        reasoning
            .iter()
            .map(|(_, item)| {
                let sealed = item["encrypted_content"].as_str().unwrap_or_default().len();
                (sealed.max(open_reasoning(item).len()) as u64).div_ceil(3)
            })
            .sum()
    });
    let reasoning_state = ReasoningState::new(
        reasoning,
        calls
            .iter()
            .filter_map(|call| crate::wire::wire_name(&call.name))
            .collect(),
        tokens,
    );
    let reasoning_unkept = if kept.refused {
        Some(ReasoningUnkept::Refused)
    } else {
        let none = reasoning_state
            .as_ref()
            .is_none_or(ReasoningState::is_empty);
        (kept.keep && none).then_some(if !reasoned {
            ReasoningUnkept::Absent { counted }
        } else if !encrypted {
            ReasoningUnkept::Unencrypted
        } else {
            ReasoningUnkept::NotBeforeACall
        })
    };
    let reasoning_carried = (kept.carried + kept.lost.items > 0).then(|| {
        let mut withheld = withheld(body);
        withheld.extend((0..kept.lost.items).map(|_| kept.lost.why.clone()));
        let mut let_go = let_go(body, &kept.carried_ids);
        let_go.extend(&kept.lost.responses);
        ReasoningCarried {
            sent: kept.carried + kept.lost.items,
            withheld,
            let_go,
        }
    });

    let mut items = progress;
    let text = texts.join("");
    if schema_requested && finish_reason == FinishReason::Stop {
        // The provider returns a constrained value as text. A value that does
        // not parse is not re-parsed or repaired here: it stays text, and the
        // loop records the missing value (no silent downgrade).
        match serde_json::from_str::<Value>(text.trim()) {
            Ok(value) => {
                let value = match &request.output_schema {
                    Some(schema) => fitting::without_absent(value, schema),
                    None => value,
                };
                items.push(InferenceOutputItem::StructuredOutput { value });
            }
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
        learned: kept.lost.learned,
        unfinished: None,
        allowances: Vec::new(),
        reached: None,
        found: request
            .searching
            .as_ref()
            .map(|_| Box::new(crate::search::Found::of_responses(&body["output"]))),
    })
}

/// Why the provider set aside each reasoning item it was sent, in its
/// words: its `input_transformations`, each item `removed` with a reason.
fn withheld(body: &Value) -> Vec<String> {
    removed(body)
        .map(|change| bounded(change["reason"].as_str().unwrap_or("unsaid")))
        .collect()
}

/// Each of `body`'s `input_transformations` that says a reasoning item was
/// removed.
fn removed(body: &Value) -> impl Iterator<Item = &Value> {
    body["input_transformations"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|change| {
            change["type"]
                .as_str()
                .is_none_or(|kind| kind == "reasoning")
                && change["action"]
                    .as_str()
                    .is_none_or(|action| action == "removed")
        })
}

/// The turn's model calls whose reasoning its caller lets go of: each whose
/// item the provider set aside, as it would again at every call, `carried`
/// naming which call left each item sent; every one sent where a removal
/// names no item.
fn let_go(body: &Value, carried: &[(String, u32)]) -> Vec<u32> {
    let mut let_go: Vec<u32> = Vec::new();
    for change in removed(body) {
        let named: Vec<u32> = match change["id"].as_str() {
            Some(id) => carried
                .iter()
                .filter(|(item, _)| item == id)
                .map(|(_, response)| *response)
                .collect(),
            None => carried.iter().map(|(_, response)| *response).collect(),
        };
        let_go.extend(named);
    }
    let_go.sort_unstable();
    let_go.dedup();
    let_go
}

/// A response that failed with this `error`, normalized by its code: one that
/// ended `failed`, or an error that came in its stream, by the `status` it
/// gives where its code is none that is known.
fn failed(error: &Value, status: Option<u16>) -> ProviderError {
    let code = error["code"].as_str().unwrap_or_default().to_owned();
    if let Some((class, said)) = plan_error(&code) {
        return ProviderError::new(class, with_param(said, error))
            .with_provider_param(&error["param"])
            .with_provider_code(code);
    }
    // The table a response refused before it streamed is read by, so one code
    // is one class whenever it comes.
    let (class, said) = crate::codes::openai(error)
        .unwrap_or_else(|| (status.map_or(ErrorClass::Unknown, status_class), ""));
    let message = bounded(error["message"].as_str().unwrap_or("the response failed"));
    let mut normalized = ProviderError::new(class, crate::codes::before(said, &message))
        .with_provider_param(&error["param"])
        .with_resumes_at(crate::codes::access_resumes(&message));
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message)
    {
        normalized = normalized.with_reported_input_tokens(counted);
    }
    if !code.is_empty() {
        normalized = normalized.with_provider_code(code);
    }
    normalized
}

/// What a person is told of a plan error, naming the parameter the plan
/// does not support when the error names one.
fn with_param(said: &str, error: &Value) -> String {
    match error["param"].as_str().filter(|p| !p.is_empty()) {
        Some(param) => format!("{said} ({})", bounded(param)),
        None => said.to_owned(),
    }
}

/// The Responses API's stream, read into its response (module docs).
#[derive(Debug)]
struct ResponsesStream {
    request: InferenceRequest,
    names: HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    /// Each function call's id, by its output's index, which its argument
    /// deltas name it by.
    calls: HashMap<u64, String>,
    usage: Usage,
    paid: Paid,
    /// What it keeps of the answer's reasoning, and carried of earlier
    /// answers'.
    kept: Kept,
    /// Each item the stream delivered whole, by its index in the answer.
    delivered: BTreeMap<u64, Value>,
    /// Which of its items are what the model writes as it works, and the last
    /// any of was shown.
    commentary: HashSet<u64>,
    progressed: Option<u64>,
    /// The answer's text so far.
    text: String,
    /// Whether any of its reasoning was shown, so that what follows begins a
    /// paragraph of its own.
    summarized: bool,
}

impl crate::sse::Assembler for ResponsesStream {
    fn usage_so_far(&self) -> Option<Usage> {
        self.usage.provider_reported.then_some(self.usage)
    }

    fn so_far(&self) -> Option<Arrived> {
        let calls = self
            .delivered
            .values()
            .filter(|item| item["type"] == "function_call" && item["status"] != "incomplete")
            .filter_map(|item| {
                let name = self.names.get(item["name"].as_str()?)?;
                let arguments = item["arguments"].as_str()?;
                serde_json::from_str::<serde_json::Map<String, Value>>(arguments).ok()?;
                Some(ToolCall {
                    call_id: item["call_id"].as_str()?.to_owned(),
                    name: name.clone(),
                    arguments: arguments.to_owned(),
                })
            })
            .collect();
        Arrived {
            text: self.text.clone(),
            calls,
        }
        .any()
    }

    fn event(
        &mut self,
        event: crate::sse::SseEvent,
    ) -> Result<crate::sse::Assembled, ProviderError> {
        let mut out = crate::sse::Assembled::default();
        let mut data: Value = serde_json::from_str(&event.data).map_err(|_| {
            ProviderError::new(ErrorClass::Unknown, "a streamed event that is not JSON")
        })?;
        let kind = data["type"]
            .as_str()
            .or(event.event.as_deref())
            .unwrap_or_default()
            .to_owned();
        let index = data["output_index"].as_u64().unwrap_or(0);
        match kind.as_str() {
            "response.output_item.added" if data["item"]["type"] == "function_call" => {
                self.calls.insert(
                    index,
                    data["item"]["call_id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                );
            }
            "response.output_item.added" if data["item"]["phase"] == COMMENTARY => {
                self.commentary.insert(index);
            }
            "response.output_text.delta" => {
                let text = data["delta"].as_str().unwrap_or_default().to_owned();
                out.events.push(if self.commentary.contains(&index) {
                    // One message's from another's.
                    let last = self.progressed.replace(index);
                    StreamEvent::ProgressDelta {
                        text: if last.is_some_and(|last| last != index) {
                            format!("\n\n{text}")
                        } else {
                            text
                        },
                    }
                } else {
                    self.text.push_str(&text);
                    StreamEvent::TextDelta { text }
                });
            }
            // Its reasoning, as OpenAI summarizes it or as a server of open
            // models gives it: shown, and kept nowhere.
            "response.reasoning_summary_part.added" if self.summarized => {
                out.events.push(StreamEvent::ReasoningSummaryDelta {
                    text: "\n\n".to_owned(),
                });
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                self.summarized = true;
                out.events.push(StreamEvent::ReasoningSummaryDelta {
                    text: data["delta"].as_str().unwrap_or_default().to_owned(),
                });
            }
            "response.function_call_arguments.delta" => {
                if let Some(call_id) = self.calls.get(&index) {
                    out.events.push(StreamEvent::ToolCallDelta {
                        call_id: call_id.clone(),
                        arguments: data["delta"].as_str().unwrap_or_default().to_owned(),
                    });
                }
            }
            "response.output_item.done" => {
                let item = &data["item"];
                let offered = item
                    .get("namespace")
                    .and_then(Value::as_str)
                    .is_none_or(|n| n == PLAN_NAMESPACE);
                if let Some(name) = self
                    .names
                    .get(item["name"].as_str().unwrap_or_default())
                    .filter(|_| offered && item["type"] == "function_call")
                {
                    out.events.push(StreamEvent::ToolCallCompleted(ToolCall {
                        call_id: item["call_id"].as_str().unwrap_or_default().to_owned(),
                        name: name.clone(),
                        arguments: item["arguments"].as_str().unwrap_or_default().to_owned(),
                    }));
                }
                // An item its server gives no index is the next one.
                let at = data["output_index"].as_u64().unwrap_or_else(|| {
                    self.delivered.keys().next_back().map_or(0, |last| last + 1)
                });
                if item.is_object() {
                    self.delivered.insert(at, item.clone());
                }
            }
            "response.completed" | "response.incomplete" | "response.failed" => {
                let mut response = data["response"].take();
                with_delivered(&mut response, std::mem::take(&mut self.delivered));
                let usage = usage_of(&response, self.paid);
                self.usage = usage;
                out.events.push(StreamEvent::UsageUpdate(usage));
                out.done = Some(
                    normalize_answer(
                        &self.request,
                        &response,
                        &self.names,
                        self.schema_requested,
                        self.request_id.clone(),
                        usage,
                        &self.kept,
                    )
                    // The response arrived whole, and its usage is the whole.
                    .map_err(|error| error.with_usage(usage).reported())?,
                );
            }
            // A stream has what went wrong in the event itself, and a connection within it.
            "error" => {
                let within = Some(&data["error"]).filter(|error| error.is_object());
                let status = data["status"]
                    .as_u64()
                    .and_then(|status| u16::try_from(status).ok());
                return Err(failed(within.unwrap_or(&data), status).with_usage(self.usage));
            }
            // The rest say what the terminal event carries whole.
            _ => {}
        }
        Ok(out)
    }

    fn ended(self) -> Result<InferenceResult, ProviderError> {
        Err(crate::sse::cut_short().with_usage(self.usage))
    }
}

/// `response`, a stream's last, given the items the stream delivered whole
/// (module docs): those, in their order, then each of its own the stream did
/// not deliver, an item known by its id, or by its place where it has none.
/// An answer is never less than what was streamed of it, as a server may end
/// its stream with a response listing fewer items than it streamed, or
/// listing them with less in them: the live check of 2026-11-21 found the
/// ChatGPT plan's answer, with its call, holding none of the reasoning it was
/// asked to keep.
fn with_delivered(response: &mut Value, delivered: BTreeMap<u64, Value>) {
    if delivered.is_empty() || !response.is_object() {
        return;
    }
    let ids: HashSet<String> = delivered
        .values()
        .filter_map(|item| item["id"].as_str().map(str::to_owned))
        .collect();
    let undelivered: Vec<Value> = response["output"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .filter(|(at, item)| match item["id"].as_str() {
            Some(id) => !ids.contains(id),
            None => !delivered.contains_key(&(*at as u64)),
        })
        .map(|(_, item)| item)
        .collect();
    response["output"] = Value::Array(delivered.into_values().chain(undelivered).collect());
}

/// The prompt's tokens as an overflow's message counts them, where it does,
/// `... resulted in 130000 tokens`: the number after `resulted in`. Nothing
/// for a message that does not say, which the provider's mostly do not.
fn counted_prompt(message: &str) -> Option<u64> {
    let (_, after) = message.split_once("resulted in")?;
    let digits: String = after
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// A non-200 response, normalized: an error status, which the provider does
/// not bill.
pub(crate) fn error_from(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    error_said(response, request_id).reported()
}

/// [`error_from`]'s error, its billing not yet marked.
fn error_said(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let error = &body["error"];
    let code = error["code"].as_str().unwrap_or_default().to_owned();
    let kind = error["type"].as_str().unwrap_or_default();
    // A plan route refusing admission answers `{"detail": ...}`, diagnostic
    // text rather than a code (OpenAI's errors page).
    let mut message = bounded(
        error["message"]
            .as_str()
            .or_else(|| body["detail"].as_str())
            .unwrap_or_default(),
    );
    if let Some((class, said)) = plan_error(&code) {
        return ProviderError::new(
            class,
            format!(
                "{} ({}){}",
                with_param(said, error),
                response.status,
                request_id
                    .map(|id| format!(", request {id}"))
                    .unwrap_or_default()
            ),
        )
        .with_provider_param(&error["param"])
        .with_provider_code(code);
    }
    // A code names one cause where a status covers many; then out of memory and
    // an output cap are read in the words, before the status says anything.
    let known = crate::codes::known(response.status, crate::codes::openai(error), &message);
    if let Some((_, said)) = known {
        message = crate::codes::before(said, &message);
    }
    // A `401` with no error of the provider's was likelier refused on the way
    // than by the provider.
    if response.status == 401 && !error.is_object() && message.is_empty() {
        message = crate::error::REFUSED_WITHOUT_ANSWER.to_owned();
    }
    let class = known.map_or_else(|| status_class(response.status), |(class, _)| class);
    let mut normalized = ProviderError::new(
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
    normalized = normalized.with_provider_param(&error["param"]);
    let provider_code = if code.is_empty() { kind } else { &code };
    if !provider_code.is_empty() {
        normalized = normalized.with_provider_code(provider_code);
    }
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message)
    {
        normalized = normalized.with_reported_input_tokens(counted);
    }
    crate::codes::Hints::of(response)
        .on(normalized.with_resumes_at(crate::codes::access_resumes(&message)))
}

/// The class of a failure with HTTP `status` that neither a code nor the
/// words said more of.
const fn status_class(status: u16) -> ErrorClass {
    match status {
        400 | 413 | 422 => ErrorClass::InvalidRequest,
        401 => ErrorClass::Authentication,
        402 => ErrorClass::Billing,
        403 => ErrorClass::Authorization,
        // A model or an endpoint that does not exist is the deployment's.
        404 => ErrorClass::NotFound,
        408 | 504 => ErrorClass::Timeout,
        429 => ErrorClass::RateLimit,
        502 | 503 => ErrorClass::Overloaded,
        500..=599 => ErrorClass::ProviderInternal,
        _ => ErrorClass::Unknown,
    }
}

#[async_trait]
impl ProviderAdapter for OpenaiAdapter {
    fn name(&self) -> &str {
        if self.server.is_some() {
            "openai_compatible"
        } else {
            "openai"
        }
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        if self.server.is_some() {
            oath_core::inference::ProviderKind::OpenaiCompatible
        } else {
            oath_core::inference::ProviderKind::Openai
        }
    }

    fn attached_bytes(&self) -> u64 {
        if self.own() {
            FILE_BYTES
        } else {
            oath_core::image::MAX_CALL_IMAGE_BYTES
        }
    }

    fn costs_at_most(&self, speed: Option<oath_core::inference::Speed>) -> u32 {
        // A plan is paid by its month.
        if self.paid() == Paid::Plan {
            return 100;
        }
        self.asks.costs_at_most(speed, crate::serving::Wire::Openai)
    }

    fn serves_for_less(&self) -> bool {
        self.asks.serves_for_less()
    }

    fn speeds(&self) -> &'static [oath_core::inference::Speed] {
        self.asks.speeds(crate::serving::Wire::Openai)
    }

    fn searches(&self) -> crate::search::Searches {
        use crate::search::Searches;
        if self.server.is_some() {
            Searches::Never
        } else {
            Searches::at(
                oath_core::inference::ProviderKind::Openai,
                &self.deployment.endpoint,
                self.on_a_plan(),
            )
        }
    }

    fn files_taken(&self) -> crate::files::FilesTaken {
        let most = crate::files::Most {
            kinds: crate::files::PDF,
            bytes: self.attached_bytes(),
            pages: 1_000,
            millis: 20 * 60 * 1_000,
            tokens: FILE_PAGE_TOKENS,
        };
        let taken = crate::files::FilesTaken {
            pdf: Some(most),
            // Of what an office program writes it reads the words alone, which this host
            // gives with the pictures in it.
            office: None,
            // Only on a key.
            sound: (!self.on_a_plan()).then_some(crate::files::Most {
                kinds: SOUNDS,
                tokens: SOUND_TOKENS,
                ..most
            }),
            video: None,
            heard_in_all: Some(SOUND_IN_ALL),
            parts: false,
            cites: false,
        };
        self.files
            .within(taken.of(&self.deployment.constraints.supported_modalities))
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        let rendering = self.render_with(request, Images::Measured, &self.sending(request))?;
        // Carried reasoning by what it holds, never by its encrypted text.
        Ok(measured(
            request,
            &rendering.body,
            |text| self.estimate_text_tokens(text),
            |attachment| self.estimate_attachment_tokens(attachment),
        )
        .saturating_add(rendering.carried_tokens))
    }

    /// **Provisional**, as the first adapter's: the provider's tokenizer is
    /// not available offline, and one token per three bytes overestimates
    /// ordinary prose and code, which is the safe direction.
    async fn count_input_tokens(&self, request: &InferenceRequest) -> Option<u64> {
        const KEYS: [&str; 6] = [
            "model",
            "input",
            "instructions",
            "tools",
            "reasoning",
            "text",
        ];
        if !self.counts.load(Ordering::Relaxed) {
            return None;
        }
        let request = &*self.files.carried(request);
        let prepared = crate::scale::prepare_off_executor(request, self.image_target())
            .await
            .ok()?;
        let rendering = self
            .render_with(request, Images::Sent(&prepared), &self.sending(request))
            .ok()?;
        let mut body = rendering.body;
        body.as_object_mut()?
            .retain(|key, _| KEYS.contains(&key.as_str()));
        let url = format!("{}/input_tokens", self.deployment.endpoint);
        let call = self.call(&url, &body, request).ok()?;
        crate::wire::counted(
            &self.access,
            self.transport.as_ref(),
            call,
            "input_tokens",
            request,
            &self.counts,
        )
        .await
    }

    /// By the provider's formula: six tokens for every five squares of 32
    /// pixels an image covers as it is sent, its models reading one whole. One
    /// whose size is not known costs what a picture of a megapixel does.
    fn estimate_attachment_tokens(&self, attachment: &oath_core::context::Attachment) -> u64 {
        if let Some(whole) = &attachment.whole {
            return crate::files::estimated(whole, FILE_PAGE_TOKENS, SOUND_TOKENS);
        }
        let pixels = attachment.pixels.unwrap_or(oath_core::image::Pixels {
            width: 1_000,
            height: 1_000,
        });
        (self.image_target().sent(pixels).patches(IMAGE_SQUARES.side) * 6).div_ceil(5)
    }

    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.len() as u64).div_ceil(3)
    }

    fn natively_represents(&self, schema: &Value) -> bool {
        self.deployment.constraints.supports_structured_output
            && !self.refused.holds(schema)
            && fitting::fitted(schema, &fitting::OPENAI).is_some()
    }

    async fn invoke(&self, request: InferenceRequest) -> Result<InferenceResult, ProviderError> {
        if self.on_a_plan() {
            // The plan route is always streamed: the stream is read whole.
            // Its cancellation is the stream's own.
            use futures_util::StreamExt as _;
            let mut stream = self.stream(request).await?;
            let mut answer = None;
            while let Some(event) = stream.next().await {
                if let StreamEvent::Completed(result) = event? {
                    answer = Some(*result);
                }
            }
            return answer.ok_or_else(crate::sse::cut_short);
        }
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

impl OpenaiAdapter {
    /// Open `rendering`, `request`'s body, as a stream.
    async fn open(
        &self,
        request: InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceStream, ProviderError> {
        let kept = Kept::from(&rendering);
        let Rendering {
            mut body, names, ..
        } = rendering;
        body["stream"] = Value::Bool(true);
        let call = self.call(&self.deployment.endpoint, &body, &request)?;
        let bounds = self.bounds.silent_at(request.reasoning);
        let bounds = self.asks.bounds(&request, bounds);
        let mut response = match request.conversation.as_ref() {
            Some(conversation) if self.keeps_a_connection() => {
                let kept = OverConnection {
                    inner: self.transport.as_ref(),
                    conversation,
                    name: format!(
                        "{} {} {}",
                        self.deployment.endpoint, self.deployment.model, self.deployment.binding.id
                    ),
                    rests: &self.rests,
                    first_event: bounds.first_event,
                };
                self.access.stream(&kept, call).await?
            }
            _ => self.access.stream(self.transport.as_ref(), call).await?,
        };
        let reached = response.peer.map(|peer| crate::http::place_of(peer.ip()));
        let request_id = response.header("x-request-id").map(str::to_owned);
        if response.status != 200 {
            // An error status, which no provider bills, though its body is
            // lost.
            let whole = response
                .collect()
                .await
                .map_err(|e| transport_error(e).reported())?;
            return Err(error_from(&whole, request_id).with_reached(reached));
        }
        if !crate::sse::is_event_stream(&mut response).await {
            let whole = response.collect().await.map_err(transport_error)?;
            let schema_requested = request.output_schema.is_some();
            return reached_through(
                &whole,
                normalize(
                    &request,
                    &whole,
                    &names,
                    schema_requested,
                    self.paid(),
                    &kept,
                ),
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
        let schema_requested = request.output_schema.is_some();
        Ok(crate::sse::drive(
            response,
            ResponsesStream {
                request,
                names,
                schema_requested,
                request_id,
                calls: HashMap::new(),
                usage: Usage::default(),
                paid: self.paid(),
                kept,
                delivered: BTreeMap::new(),
                commentary: HashSet::new(),
                progressed: None,
                text: String::new(),
                summarized: false,
            },
            // It gives no sign of its reasoning, which its model may do for
            // longer than any quiet one should last.
            bounds,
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

#[cfg(test)]
mod tests {
    use super::*;

    // What a refusal costs is as narrow as it says: the item OpenAI names is
    // its own answer's, or every answer's where it names none; a server that
    // does not know the state is asked for none again; and at OpenAI a refusal
    // that says nothing of reasoning is the call's.
    #[test]
    fn a_refusal_costs_no_more_than_it_says() {
        let sending = Sending {
            takes: Takes::ALL,
            carry: true,
            leaving: Vec::new(),
        };
        let placed = [(1, 0), (4, 2), (5, 2)];
        let said = |code: &str, param: &str, message: &str| {
            ProviderError::new(ErrorClass::InvalidRequest, message)
                .with_provider_code(code)
                .with_provider_param(&json!(param))
        };
        let leaving = |answers: &[u32]| {
            Some((
                Sending {
                    takes: Takes::ALL,
                    carry: true,
                    leaving: answers.to_vec(),
                },
                false,
            ))
        };
        let none = Some((
            Sending {
                takes: Takes::ALL,
                carry: false,
                leaving: Vec::new(),
            },
            true,
        ));
        for own in [true, false] {
            let without = |error| without(&sending, true, &placed, Sent::default(), &error, own);
            let unread = "invalid_encrypted_content";
            assert_eq!(
                without(said(unread, "input[4].encrypted_content", "unverified")),
                leaving(&[2])
            );
            assert_eq!(
                without(said(unread, "input", "unverified")),
                leaving(&[0, 2])
            );
            assert_eq!(
                without(said("unknown_parameter", "include", "Unknown parameter")),
                none
            );
            assert_eq!(
                without(said("", "input", "Invalid value for input")),
                if own { None } else { none.clone() }
            );
            assert_eq!(
                without(ProviderError::new(
                    ErrorClass::ProviderInternal,
                    "reasoning failed"
                )),
                None,
                "an outage refuses nothing"
            );
        }
        assert_eq!(
            without(
                &sending,
                true,
                &placed,
                Sent::default(),
                &said(
                    "",
                    "input",
                    "Item 'rs_1' of type 'reasoning' lacks what followed it"
                ),
                true
            ),
            leaving(&[0, 2])
        );
        assert_eq!(
            without(
                &sending,
                true,
                &placed,
                Sent::default(),
                &said("unsupported_value", "reasoning.effort", "no such reasoning"),
                true
            ),
            None,
            "a level the model lacks is not the state's"
        );
    }

    #[test]
    fn usage_keeps_cached_input_apart_and_reasoning_within_output() {
        let usage = usage_of(
            &json!({ "usage": {
                "input_tokens": 1_000,
                "input_tokens_details": { "cached_tokens": 600, "cache_write_tokens": 100 },
                "output_tokens": 300,
                "output_tokens_details": { "reasoning_tokens": 200 }
            }}),
            Paid::Key { regional: false },
        );
        assert_eq!(usage.input_tokens, 300);
        assert_eq!(usage.cached_input_tokens, Some(600));
        assert_eq!(usage.cache_write_tokens, Some(100));
        assert_eq!(usage.sent_input_tokens(), 1_000);
        assert_eq!(usage.output_tokens, 300);
        assert_eq!(usage.reasoning_tokens, None, "billed as the output it is");
        assert_eq!(usage.thinking_tokens, Some(200));
        assert_eq!(usage.price_percent, None);
        assert!(usage.provider_reported);
    }

    // A call is priced as it was served, whatever was asked for; a plan's costs
    // nothing however it was.
    #[test]
    fn a_call_is_priced_by_the_tier_that_served_it() {
        for (tier, regional, percent) in [
            ("default", false, None),
            ("flex", false, Some(50)),
            ("priority", false, Some(200)),
            ("ultrafast", false, Some(600)),
            ("default", true, Some(110)),
            ("priority", true, Some(220)),
        ] {
            let served = json!({ "service_tier": tier, "usage": { "input_tokens": 1 } });
            let usage = usage_of(&served, Paid::Key { regional });
            assert_eq!(usage.price_percent, percent, "{tier} {regional}");
            assert_eq!(usage_of(&served, Paid::Plan).price_percent, None);
        }
    }

    #[test]
    fn an_overflows_count_is_read_where_its_message_gives_one() {
        assert_eq!(
            counted_prompt(
                "This model's maximum context length is 128000 tokens. However, your messages \
                 resulted in 130512 tokens."
            ),
            Some(130_512)
        );
        assert_eq!(
            counted_prompt("Your input exceeds the context window of this model."),
            None
        );
    }
}
