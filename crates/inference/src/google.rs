//! The third live provider: Google's Gemini models over its Interactions API.
//!
//! It is held to the rules [`crate::anthropic`] is: the deployment is the host's,
//! the credential is resolved for each call and goes nowhere but the
//! `x-goog-api-key` header, and the transport refuses plain HTTP to anything but a
//! loopback address. Where it differs:
//!
//! * **Nothing of a conversation is kept there.** The API keeps every call for
//!   weeks unless told not to, so every request says `store: false`, whatever asked
//!   for it.
//! * **An answer goes back whole or as text.** Google takes back an earlier answer
//!   of a turn only as it wrote it, every step in its order: its thoughts, each
//!   signed, its words and its calls under its own identities. So an answer's
//!   [`ReasoningState`] here is the whole of it, and the turn's newest answers go
//!   back so as far as every one of them is held and fits; the calls of an answer
//!   before those go in the user's input as text, each with its result. A request
//!   whose steps its server will not read is sent once more with all of it as
//!   text.
//! * **Reasoning** is its `thinking_level`, `MINIMAL` to `XHIGH`. A model that
//!   reasons cannot be told not to, so `OFF` is refused for one, and `MAX` for
//!   every one; the probe finds the levels a model has. A summary of it is asked
//!   for where a person watches, shown, and kept nowhere.
//! * **A call keeps to its tool's schema** by `tool_choice: validated`, and comes in
//!   pieces, so that a long one gives a sign of itself; the host judges it all the
//!   same.
//! * **An answer cut off goes on** where Google gives a token for it: at its limit,
//!   at the most one request writes, or where its stream was lost past a point it
//!   goes on from. What it may write counts every part of the answer together.
//! * **Usage** counts cached input inside its input and thoughts beside its output.
//!   What was written to the cache it does not say, so all that was not read from it
//!   is counted as written: a cost is then never less than what is charged.
//!
//! # Images
//!
//! An image is a part of the user's input after the text of the result that showed
//! it, or stands inside a call's result. PNG, JPEG and WebP; a GIF goes as a PNG.
//!
//! # Streaming
//!
//! Every call is streamed, since Google ends one that is not after ten minutes, and
//! a streamed one after [`LONGEST_CALL`]. Its events name each step as it begins,
//! what is added to it and that it ended; the answer is those steps, since the event
//! that ends the stream gives only its status and its usage.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::header::HeaderValue;
use oath_core::ids::InvocationId;
use oath_core::inference::{FinishReason, ModelConstraints, ReasoningIntensity, Usage};
use oath_core::time::Timestamp;
use serde_json::{Map, Value, json};

use crate::access::{Access, Call, KeyIn};
use crate::configuration::ThinkingShown;
use crate::contract::{
    Arrived, InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream,
    ProviderAdapter, ReasoningCarried, ReasoningState, ReasoningUnkept, StreamEvent, ToolCall,
    Unfinished,
};
use crate::credential::{CredentialBinding, CredentialResolver};
use crate::error::{ErrorClass, ProviderError};
use crate::fitting;
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::wire::{
    Images, Pairing, Part, Rendered, bounded, exchanges, measured, reach, reached_through,
    refused_as_asked, split, tool_names, transport_error,
};

/// The Interactions API's endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://generativelanguage.googleapis.com/v1beta/interactions";

/// How long a streamed call may take to begin when its deployment names no limit.
/// **Provisional**, as the first adapter's.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// How long Google lets a streamed call go on.
pub const LONGEST_CALL: Duration = Duration::from_secs(20 * 60);

/// The shortest prompt Google's cache keeps, in tokens.
const CACHED_FROM: u64 = 4_096;

/// What a picture takes of the window at the resolution one is read at unasked, in
/// tokens, whatever its size. **Provisional**: one of Google's pages says so and
/// another counts by tiles, which comes to less for most.
const IMAGE_TOKENS: u64 = 1_120;

/// What of an office program's it reads as it is: a sheet is given as its cells instead.
const OFFICE: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.presentation",
    "application/msword",
    "application/vnd.ms-powerpoint",
];

/// The kinds of recording it hears, and of video it sees.
const SOUNDS: &[&str] = &[
    "audio/wav",
    "audio/mpeg",
    "audio/mp4",
    "audio/aiff",
    "audio/aac",
    "audio/ogg",
    "audio/flac",
    "audio/webm",
];
const VIDEOS: &[&str] = &[
    "video/mp4",
    "video/mpeg",
    "video/quicktime",
    "video/x-msvideo",
    "video/x-flv",
    "video/webm",
    "video/3gpp",
];

/// What a page costs beside its words, and twice that looked at closely.
const PAGE_TOKENS: u64 = 560;

/// What a second of sound costs, and a frame of a video. **Provisional**: Google's pages
/// give two figures for each, and these are the greater.
const SOUND_TOKENS: u64 = 32;
const FRAME_TOKENS: u64 = 258;

/// The most bytes of pictures, sound and moving pictures a call carries.
///
/// **Provisional**: 20 MB a request by Google's page on sound and 100 by two others; the
/// smaller, once written as text, with room for the rest.
const FILE_BYTES: u64 = 13 * 1024 * 1024;

/// The most bytes of files a call carries, documents among them: 50 MB for those by all of its
/// pages, once written as text, with room for the rest.
const DOCUMENT_BYTES: u64 = 34 * 1024 * 1024;

/// As [`IMAGE_TOKENS`], for one looked at closely.
const CLOSELY_TOKENS: u64 = 2_240;

/// What of a request its server takes: all of it, until it refuses a part by
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Takes {
    /// Calls held to their tools' schemas.
    validated: bool,
    /// A call's arguments in pieces, as they are written.
    pieces: bool,
    /// Summaries of its model's thoughts.
    summaries: bool,
    /// Being told to write nothing to its cache.
    uncached: bool,
    /// A picture read at a finer resolution than one is unasked.
    closely: bool,
}

impl Takes {
    const ALL: Self = Self {
        validated: true,
        pieces: true,
        summaries: true,
        uncached: true,
        closely: true,
    };

    /// What to send instead of this to a server that refused a request saying
    /// `said`; nothing where it names nothing of it.
    fn without(self, said: &str) -> Option<Self> {
        let names = |word: &str| said.contains(word);
        let less = Self {
            validated: self.validated && !names("tool_choice") && !names("validated"),
            pieces: self.pieces && !names("stream_function_call_arguments"),
            summaries: self.summaries && !names("thinking_summaries"),
            uncached: self.uncached && !names("cache_control"),
            closely: self.closely && !names("resolution") && !names("ultra_high"),
        };
        (less != self).then_some(less)
    }
}

/// What a call was refused for and then sent without.
#[derive(Debug, Clone, Default)]
struct Lost {
    /// How many of earlier answers' thoughts.
    thoughts: usize,
    /// The model calls whose answers they were, which the turn lets go of.
    responses: Vec<u32>,
    /// Why, in the provider's words.
    why: String,
    /// What its person should know of the deployment for it.
    learned: Option<oath_core::inference::ServingNote>,
}

/// A call's body, rendered, and what its answer is read by.
struct Sending {
    body: Value,
    /// The rendered tool names, back to the catalogue's.
    names: HashMap<String, String>,
    /// Whether the answer is kept for the turn's next call.
    keep: bool,
    /// How many of earlier answers' thoughts it carries, and what those take of the
    /// window.
    carried: usize,
    carried_tokens: u64,
    /// The turn's model calls whose answers it carries.
    responses: Vec<u32>,
    /// What the call was refused for before it was sent so.
    lost: Lost,
}

/// An answer Google cut off and goes on with: what its call sent, the steps it had
/// written, the token that says where it stopped, and what it has used of what it
/// may write.
struct Hop {
    sending: Arc<Sending>,
    steps: Vec<Value>,
    token: String,
    used: u64,
}

/// One configured deployment of the Interactions API, as the operator declared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleDeployment {
    /// The model name the API is asked for. Never a default of this crate's.
    pub model: String,
    /// The Interactions endpoint.
    pub endpoint: String,
    /// What the operator declares the model can do.
    pub constraints: ModelConstraints,
    /// The credential the deployment uses.
    pub binding: CredentialBinding,
    /// How long one call may take to begin.
    pub timeout: Duration,
}

/// The Interactions adapter.
///
/// `Debug` is written by hand: it shows the deployment and nothing of the
/// resolver, so no credential source can leak material through a log line about
/// the adapter.
pub struct GoogleAdapter {
    deployment: GoogleDeployment,
    access: Access,
    transport: Arc<dyn HttpTransport>,
    inflight: Arc<Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>>,
    bounds: crate::sse::StreamBounds,
    shown: ThinkingShown,
    takes: Mutex<Takes>,
    /// The schemas its server refused.
    refused: fitting::Refused,
    /// What its server was found to take of files.
    files: crate::files::Refusals,
    /// How it asks to be served.
    asks: crate::serving::Asks,
    /// Whether its server counts a prompt it is asked to.
    counts: AtomicBool,
}

impl std::fmt::Debug for GoogleAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAdapter")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

/// A part of the user's input, or of a call's result, as the API takes it.
fn content_part(part: &Part) -> Value {
    match part {
        Part::Text(text) => json!({ "type": "text", "text": text }),
        Part::Image {
            media_type,
            data,
            closely,
        } => {
            let mut image = json!({ "type": "image", "mime_type": media_type, "data": data });
            if *closely {
                image["resolution"] = json!("ultra_high");
            }
            image
        }
        Part::File {
            whole,
            data,
            closely,
        } => file_content(whole, data, *closely),
    }
}

/// A file as the API takes it, and what of it is meant.
fn file_content(whole: &oath_core::look::Whole, data: &str, closely: bool) -> Value {
    use oath_core::inference::Modality;
    let kind = match oath_core::look::Whole::modality_of(&whole.essence) {
        Some(Modality::Audio) => "audio",
        Some(Modality::Video) => "video",
        _ => "document",
    };
    // Its own names for some kinds.
    let named = match whole.essence.as_str() {
        "audio/mp4" => "audio/m4a",
        "video/quicktime" => "video/mov",
        "video/x-msvideo" => "video/avi",
        essence => essence,
    };
    let mut file = json!({ "type": kind, "mime_type": named, "data": data });
    if closely && kind != "audio" {
        // The finest there is of a page: `ultra_high` is a picture's.
        file["resolution"] = json!("high");
    }
    let mut processing = json!({ "type": "static" });
    let seconds = |millis: u64| format!("{}.{:03}s", millis / 1_000, millis % 1_000);
    if let Some((first, last)) = whole.part.pages {
        processing["page_options"] = json!({ "start_page": first, "end_page": last });
    }
    if let Some(from) = whole.part.from {
        processing["start_offset"] = json!(seconds(from));
    }
    if let Some(until) = whole.part.until {
        processing["end_offset"] = json!(seconds(until));
    }
    if let Some(frames) = whole.part.frames {
        processing["fps"] = json!(f64::from(frames.clamp(1, 24_000)) / 1_000.0);
    }
    if !whole.part.is_all() {
        file["processing"] = processing;
    }
    file
}

/// The first of the turn's model calls from which every one's answer is held whole
/// and fits, so that those go back as they came and the calls before them as text.
fn held_from(request: &InferenceRequest) -> u32 {
    let mut calls: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for call in request
        .context
        .messages
        .iter()
        .filter_map(|message| message.call.as_ref())
    {
        calls
            .entry(call.response)
            .or_default()
            .push(crate::wire::wire_name(&call.tool).unwrap_or_default());
    }
    // With no call there is none to take back: whatever was said goes as it was.
    let mut from = if calls.is_empty() { 0 } else { u32::MAX };
    for (response, names) in calls.iter().rev() {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let held = request.carried_for(*response).is_some_and(|kept| {
            kept.fits && kept.state.steps().is_some() && kept.state.order(&names).is_some()
        });
        if !held {
            break;
        }
        from = *response;
    }
    from
}

/// `step` as it is measured: a thought by the tokens it holds, counted apart, and
/// nothing by its signature.
fn unsigned(step: &Value) -> Value {
    if step["type"] == "thought" {
        return json!({ "type": "thought" });
    }
    let mut step = step.clone();
    if let Some(step) = step.as_object_mut() {
        step.remove("signature");
    }
    step
}

/// Whether any text of `value` but a signature holds a character no person sees or
/// the mark of the host's elements: a step that does is not sent back as it is.
fn holds_what_is_not_sent(value: &Value, mark: Option<&str>) -> bool {
    match value {
        Value::String(text) => {
            oath_core::text::strip_invisible(text).1 > 0
                || mark.is_some_and(|mark| text.to_ascii_lowercase().contains(mark))
        }
        Value::Array(items) => items.iter().any(|item| holds_what_is_not_sent(item, mark)),
        Value::Object(map) => map
            .iter()
            .filter(|(key, _)| *key != "signature")
            .any(|(_, value)| holds_what_is_not_sent(value, mark)),
        _ => false,
    }
}

/// Whether `error` refuses a request for the steps of an earlier answer it sent
/// back.
fn refuses_steps(error: &ProviderError) -> bool {
    let said = error.message.to_lowercase();
    refused_as_asked(error)
        && ["thought_signature", "thought signature", "'thought'"]
            .iter()
            .any(|word| said.contains(word))
}

impl GoogleAdapter {
    /// An adapter for `deployment`, resolving its credential through `resolver`
    /// and sending through `transport`.
    #[must_use]
    pub fn new(
        deployment: GoogleDeployment,
        resolver: Arc<dyn CredentialResolver>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self::reached_by(deployment, Access::key(resolver), transport)
    }

    /// An adapter for `deployment`, `access` saying who calls.
    #[must_use]
    pub fn reached_by(
        deployment: GoogleDeployment,
        access: Access,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            deployment,
            access,
            transport,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            bounds: crate::sse::StreamBounds::default(),
            shown: ThinkingShown::default(),
            takes: Mutex::new(Takes::ALL),
            refused: fitting::Refused::default(),
            files: crate::files::Refusals::default(),
            asks: crate::serving::Asks::default(),
            counts: AtomicBool::new(true),
        }
    }

    /// The same adapter, asking to be served as `serving` says: a deployment's `speed` and
    /// the settings beside it.
    #[must_use]
    pub fn served_as(mut self, serving: crate::serving::Serving) -> Self {
        self.asks = crate::serving::Asks::of(serving);
        self
    }

    /// The same adapter, its streams held to `bounds`: a deployment's
    /// `first_event_seconds`, `stall_seconds` and `timeout_seconds`.
    #[must_use]
    pub const fn with_stream_bounds(mut self, bounds: crate::sse::StreamBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The same adapter, asking for summaries of its model's thoughts as `shown`
    /// says: a deployment's `thinking_shown`.
    #[must_use]
    pub const fn with_thinking_shown(mut self, shown: ThinkingShown) -> Self {
        self.shown = shown;
        self
    }

    /// The deployment it serves.
    #[must_use]
    pub const fn deployment(&self) -> &GoogleDeployment {
        &self.deployment
    }

    fn takes(&self) -> std::sync::MutexGuard<'_, Takes> {
        self.takes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What a call's images are scaled to: the native edge its model declares, and
    /// none of them a GIF.
    fn image_target(&self) -> crate::scale::Target {
        crate::scale::Target {
            no_gif: true,
            ..crate::scale::target_for(&self.deployment.constraints, None)
        }
    }

    /// The request body for `request`, and the map from rendered tool names back to
    /// the catalogue's.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorClass::UnsupportedParameter`] for what this deployment cannot
    /// carry: an attachment, a reasoning level, or a schema it cannot constrain to;
    /// and [`ErrorClass::InvalidToolSchema`] for tool names that cannot be rendered
    /// distinctly.
    pub fn render(
        &self,
        request: &InferenceRequest,
    ) -> Result<(Value, HashMap<String, String>), ProviderError> {
        let prepared = crate::scale::prepare_here(request, self.image_target());
        let takes = *self.takes();
        self.rendered(request, Images::Sent(&prepared), takes, true)
            .map(|sending| (sending.body, sending.names))
    }

    /// `request`'s body, its images written as their call prepared them or, to be
    /// measured, left empty, and earlier answers sent back as they came where
    /// `steps`. A request it cannot render is never sent.
    fn rendered(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        takes: Takes,
        steps: bool,
    ) -> Result<Sending, ProviderError> {
        self.body(request, images, takes, steps)
            .map_err(ProviderError::not_sent)
    }

    fn body(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        takes: Takes,
        steps: bool,
    ) -> Result<Sending, ProviderError> {
        let constraints = &self.deployment.constraints;
        let from = if steps { held_from(request) } else { u32::MAX };
        let mut rendered = split(request, constraints, images, Pairing::NativeFrom(from))?;
        if !takes.closely {
            rendered = rendered.seen_plainly();
        }
        let Rendered {
            system,
            user,
            pairs,
            words,
            mut after,
            ..
        } = rendered;
        let (tools, names) = tool_names(request)?;

        let mut input = vec![json!({
            "type": "user_input",
            "content": user.iter().map(content_part).collect::<Vec<_>>(),
        })];
        let (mut carried, mut carried_tokens, mut responses) = (0, 0, Vec::new());
        for made in exchanges(&pairs, &after) {
            let answer = made.pairs;
            let names: Vec<&str> = answer.iter().map(|pair| pair.name.as_str()).collect();
            // What came once it was answered, a step of the person's side.
            let since = after.remove(&made.response).map(|parts| {
                json!({
                    "type": "user_input",
                    "content": parts.iter().map(content_part).collect::<Vec<_>>(),
                })
            });
            // Each that made calls is one `held_from` found held whole; one that only spoke may
            // be sent as what it said.
            let Some((kept, order)) = request
                .carried_for(made.response)
                .filter(|kept| kept.state.steps().is_some())
                .and_then(|kept| kept.state.order(&names).map(|order| (kept, order)))
            else {
                if let Some(said) = words.get(&made.response) {
                    input.push(json!({
                        "type": "model_output",
                        "content": [{ "type": "text", "text": said }],
                    }));
                }
                input.extend(since);
                continue;
            };
            carried += kept.state.len();
            carried_tokens += kept.state.tokens();
            responses.push(kept.response);
            let mut answering = order.into_iter().map(|at| &answer[at]);
            let mut results = Vec::new();
            for step in kept.state.steps().into_iter().flatten() {
                if step["type"] == "function_call"
                    && let Some(pair) = answering.next()
                {
                    results.push(json!({
                        "type": "function_result",
                        "call_id": step["id"],
                        "name": step["name"],
                        "is_error": pair.failed,
                        "result": if pair.images.is_empty() {
                            Value::String(pair.output.clone())
                        } else {
                            std::iter::once(json!({ "type": "text", "text": pair.output }))
                                .chain(pair.images.iter().map(content_part))
                                .collect()
                        },
                    }));
                }
                input.push(match images {
                    Images::Measured => unsigned(step),
                    Images::Sent(_) => step.clone(),
                });
            }
            input.extend(results);
            input.extend(since);
        }

        let mut generation = json!({
            "max_output_tokens": request
                .max_output_tokens
                .unwrap_or(constraints.output_limit)
                .min(constraints.output_limit),
        });
        // Each level is one of the API's own, so none is approximated: a model
        // without one refuses it, which is how a probe finds the levels it has.
        let level = match request.reasoning {
            ReasoningIntensity::Off if request.reasons_by_default => {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "a Gemini model that thinks cannot be told not to",
                ));
            }
            ReasoningIntensity::Off => None,
            // Google's own API takes it of the same models.
            ReasoningIntensity::Minimal
                if self.deployment.model.starts_with("gemini-4")
                    && crate::places::cloud(&self.deployment.endpoint)
                        == Some(crate::places::Cloud::Google) =>
            {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "Gemini 4 has no `minimal` level of thinking on Google Cloud",
                ));
            }
            ReasoningIntensity::Minimal => Some("minimal"),
            ReasoningIntensity::Low => Some("low"),
            ReasoningIntensity::Medium => Some("medium"),
            ReasoningIntensity::High => Some("high"),
            ReasoningIntensity::Xhigh => Some("xhigh"),
            ReasoningIntensity::Max => {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "the Interactions API has no level of thinking above `xhigh`",
                ));
            }
        };
        if let Some(level) = level {
            generation["thinking_level"] = json!(level);
            // Shown to a person who watches, and kept nowhere.
            if takes.summaries && request.watched && self.shown != ThinkingShown::Off {
                generation["thinking_summaries"] = json!("auto");
            }
        }
        let mut body = json!({
            "model": self.deployment.model,
            "input": input,
            // Google keeps a call for weeks where this is not said.
            "store": false,
            "stream": true,
        });
        if !system.is_empty() {
            body["system_instruction"] = Value::String(system.join("\n\n"));
        }
        if !tools.is_empty() {
            generation["tool_choice"] = json!(if takes.validated { "validated" } else { "auto" });
            if takes.pieces {
                generation["stream_function_call_arguments"] = Value::Bool(true);
            }
            body["tools"] = tools
                .iter()
                .map(|(rendered, tool)| {
                    let (description, parameters) = fitting::told(tool);
                    json!({
                        "type": "function",
                        "name": rendered,
                        "description": description,
                        // As its rules have it where it can be, and otherwise as
                        // it is: the host judges a call either way.
                        "parameters": fitting::fitted(&parameters, &fitting::GOOGLE)
                            .unwrap_or_else(|| parameters.into_owned()),
                    })
                })
                .collect();
        }
        body["generation_config"] = generation;
        // What nothing comes after is written to no cache.
        if takes.uncached && !request.keeps_reasoning {
            body["cache_control"] = json!({ "mode": "off" });
        }
        if let Some(schema) = &request.output_schema {
            let fitted = self
                .natively_represents(schema)
                .then(|| fitting::fitted(schema, &fitting::GOOGLE))
                .flatten();
            let Some(schema) = fitted else {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "the output schema uses a feature this provider cannot constrain to",
                ));
            };
            body["response_format"] = json!({
                "type": "text",
                "mime_type": "application/json",
                "schema": schema,
            });
        }
        Ok(Sending {
            body,
            names,
            keep: request.keeps_reasoning,
            carried,
            carried_tokens,
            responses,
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
            reach: reach(Reach::Anywhere, request),
            key_in: KeyIn::Header("x-goog-api-key"),
        })
    }

    /// What `request` came to, its files left out where the server takes none, or not one
    /// of these.
    async fn answered(&self, request: &InferenceRequest) -> Result<InferenceStream, ProviderError> {
        let at_less = || self.answered_as_served(request);
        if let Some(answered) = self.asks.at_less(request, at_less).await {
            self.asks.over(request);
            return answered;
        }
        let request = &*self.asks.at_the_ordinary_price(request);
        loop {
            match self.answered_as_served(request).await {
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
    ) -> Result<InferenceStream, ProviderError> {
        let carried = self.files.carried(request);
        match self.answered_with_files(&carried).await {
            Err(error) => match self.files.less(&carried, &error) {
                Some(less) => self.answered_with_files(&less).await,
                None => Err(error),
            },
            answered => answered,
        }
    }

    /// `request`'s answer, streamed, sent again without each thing its server
    /// refuses it for that it may be sent without. Each time it is sent with less,
    /// so it ends.
    async fn answered_with_files(
        &self,
        request: &InferenceRequest,
    ) -> Result<InferenceStream, ProviderError> {
        if let Some(unfinished) = &request.continuing {
            return self.go_on(request, unfinished).await;
        }
        let prepared = crate::scale::prepare_off_executor(request, self.image_target()).await?;
        let mut takes = *self.takes();
        // What holds for the adapter's life once the call is answered.
        let mut learned = takes;
        let (mut steps, mut lost) = (true, Lost::default());
        loop {
            let mut sending = self.rendered(request, Images::Sent(&prepared), takes, steps)?;
            sending.lost = lost.clone();
            self.asks
                .put(request, &mut sending.body, crate::serving::Wire::Google);
            sending.lost.learned = self.asks.learned(request);
            let sending = Arc::new(sending);
            let error = match self
                .open(request, &sending, sending.body.clone(), Vec::new(), 0)
                .await
            {
                Ok(stream) => {
                    *self.takes() = learned;
                    return Ok(stream);
                }
                Err(error) => error,
            };
            if crate::files::refuses_one(request, &error).is_some() {
                return Err(error);
            }
            if steps && !sending.responses.is_empty() && refuses_steps(&error) {
                steps = false;
                lost = Lost {
                    thoughts: sending.carried,
                    responses: sending.responses.clone(),
                    why: error.message.clone(),
                    learned: None,
                };
                continue;
            }
            // A tool's schema it could not hold a call to: this call, then, is
            // not held to them.
            if error.class == ErrorClass::InvalidToolSchema && takes.validated {
                takes.validated = false;
                continue;
            }
            let less = refused_as_asked(&error)
                .then(|| learned.without(&error.message))
                .flatten();
            let Some(less) = less else {
                return Err(self.refused.noting(request.output_schema.as_ref(), error));
            };
            learned = less;
            takes = Takes {
                validated: takes.validated && less.validated,
                ..less
            };
        }
    }

    /// Go on with `unfinished`, an answer Google cut off: the same request, its
    /// token, and room for as much more as `request` may write. A refusal of it is
    /// final.
    async fn go_on(
        &self,
        request: &InferenceRequest,
        unfinished: &Unfinished,
    ) -> Result<InferenceStream, ProviderError> {
        let hop = unfinished.state::<Hop>().ok_or_else(|| {
            ProviderError::new(
                ErrorClass::InvalidRequest,
                "the answer to go on with is another deployment's",
            )
            .not_sent()
        })?;
        let constraints = &self.deployment.constraints;
        let more = request
            .max_output_tokens
            .unwrap_or(constraints.output_limit)
            .min(constraints.output_limit);
        let mut body = hop.sending.body.clone();
        body["continuation_token"] = json!(hop.token);
        // Google's limit is of every part of the answer together.
        body["generation_config"]["max_output_tokens"] =
            json!(hop.used.saturating_add(more).min(constraints.context_limit));
        self.open(request, &hop.sending, body, hop.steps.clone(), hop.used)
            .await
    }

    /// Open `body`, `request`'s as `sending` renders it, as a stream, after
    /// `earlier`, the steps of the answer it goes on with, which has used `used` of
    /// what it may write.
    async fn open(
        &self,
        request: &InferenceRequest,
        sending: &Arc<Sending>,
        body: Value,
        earlier: Vec<Value>,
        used: u64,
    ) -> Result<InferenceStream, ProviderError> {
        let call = self.call(&self.deployment.endpoint, &body, request)?;
        let mut response = self.access.stream(self.transport.as_ref(), call).await?;
        let reached = response.peer.map(|peer| crate::http::place_of(peer.ip()));
        let request_id = response.header("x-request-id").map(str::to_owned);
        let date = response.header("date").and_then(crate::codes::http_date);
        if response.status != 200 {
            let whole = response
                .collect()
                .await
                .map_err(|e| transport_error(e).reported())?;
            return Err(error_from(&whole).with_reached(reached));
        }
        let mut answer = Answer {
            request: request.clone(),
            sending: Arc::clone(sending),
            request_id,
            earlier,
            used,
        };
        if !crate::sse::is_event_stream(&mut response).await {
            let whole = response.collect().await.map_err(transport_error)?;
            return reached_through(&whole, answer.whole(&whole)).map(crate::sse::answered);
        }
        let invocation_id = request.invocation_id;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(invocation_id, stop);
        let inflight = Arc::clone(&self.inflight);
        // It gives no sign of its thinking but the summaries a watched call asks
        // for, and one asked at no level thinks at its model's own.
        let level = match request.reasoning {
            ReasoningIntensity::Off => ReasoningIntensity::High,
            level => level,
        };
        let bounds = (self.asks).bounds(&answer.request, self.bounds.silent_at(level));
        answer.request.attachments.clear();
        Ok(crate::sse::drive(
            response,
            InteractionStream {
                answer,
                date,
                began: tokio::time::Instant::now(),
                steps: BTreeMap::new(),
                arguments: HashMap::new(),
                usage: None,
                checkpoint: None,
                summarized: false,
            },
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

/// What an answer is read by, whole or streamed.
struct Answer {
    request: InferenceRequest,
    sending: Arc<Sending>,
    request_id: Option<String>,
    /// The steps of the answer it goes on with, and what that has used of what it
    /// may write.
    earlier: Vec<Value>,
    used: u64,
}

impl Answer {
    /// The answer of a server that sent it whole.
    fn whole(&mut self, response: &HttpResponse) -> Result<InferenceResult, ProviderError> {
        let mut body: Value = serde_json::from_slice(&response.body)
            .map_err(|e| crate::error::not_json(response, self.request_id.as_deref(), &e))?;
        let steps = match body["steps"].take() {
            Value::Array(steps) => steps,
            _ => Vec::new(),
        };
        self.read(&body, steps, None)
    }

    /// `interaction`, an answer that ended, of `steps`, and the point it was last
    /// told it goes on from, which a server may tell apart from its end.
    fn read(
        &self,
        interaction: &Value,
        steps: Vec<Value>,
        checkpoint: Option<&Checkpoint>,
    ) -> Result<InferenceResult, ProviderError> {
        // Read first: an answer this adapter refuses was still billed.
        let usage = usage_of(
            &interaction["usage"],
            interaction["service_tier"].as_str(),
            self.sending.body.get("cache_control").is_some(),
        );
        let finish = match interaction["status"].as_str().unwrap_or_default() {
            "completed" | "requires_action" => None,
            "incomplete" | "requires_continuation" | "budget_exceeded" => {
                Some(FinishReason::Length)
            }
            "cancelled" => Some(FinishReason::Cancelled),
            "failed" => {
                let error = interaction["errors"]
                    .get(0)
                    .unwrap_or(&interaction["error"]);
                return Err(said(error, None).with_usage(usage).reported());
            }
            other => {
                return Err(ProviderError::new(
                    ErrorClass::Unknown,
                    format!(
                        "the interaction's status is {other:?}, which no request here asks for"
                    ),
                )
                .with_usage(usage)
                .reported());
            }
        };
        // The token its end gives goes on from there; one told apart from it, from
        // where it was told.
        let left = (finish == Some(FinishReason::Length))
            .then(|| match interaction["continuation_token"].as_str() {
                Some(token) => Some((steps.clone(), token.to_owned())),
                None => checkpoint.map(|at| (at.steps.clone(), at.token.clone())),
            })
            .flatten();
        self.made(steps, usage, finish, left, interaction["id"].as_str())
            .map_err(|error| error.with_usage(usage).reported())
    }

    /// The result of `steps`, after what it goes on with, cut off where `finish`
    /// says so and going on from `left` where there is a token for it.
    fn made(
        &self,
        steps: Vec<Value>,
        usage: Usage,
        finish: Option<FinishReason>,
        left: Option<(Vec<Value>, String)>,
        id: Option<&str>,
    ) -> Result<InferenceResult, ProviderError> {
        let used = self.used.saturating_add(usage.output_tokens);
        let unfinished = left.map(|(steps, token)| {
            Unfinished::new(Hop {
                sending: Arc::clone(&self.sending),
                steps: joined(&self.earlier, steps),
                token,
                used,
            })
        });
        let steps = joined(&self.earlier, steps);
        let mut text = String::new();
        let mut calls: Vec<ToolCall> = Vec::new();
        let (mut thoughts, mut signed) = (0_usize, false);
        for step in &steps {
            match step["type"].as_str().unwrap_or_default() {
                "thought" => {
                    thoughts += 1;
                    signed |= step["signature"].as_str().is_some_and(|s| !s.is_empty());
                }
                "model_output" => {
                    for part in step["content"].as_array().into_iter().flatten() {
                        match part["type"].as_str().unwrap_or_default() {
                            "text" => text.push_str(part["text"].as_str().unwrap_or_default()),
                            other => {
                                return Err(ProviderError::new(
                                    ErrorClass::Unknown,
                                    format!("unexpected message content {other:?}"),
                                ));
                            }
                        }
                    }
                }
                "function_call" => {
                    let rendered = step["name"].as_str().unwrap_or_default();
                    let Some(name) = self.sending.names.get(rendered) else {
                        return Err(ProviderError::written_badly(format!(
                            "the model called {rendered:?}, which was not offered"
                        )));
                    };
                    let given = arguments_of(step);
                    calls.push(ToolCall {
                        call_id: step["id"].as_str().unwrap_or_default().to_owned(),
                        name: name.clone(),
                        // A field left out may have come as null.
                        arguments: match self.request.tools.iter().find(|t| t.name == *name) {
                            Some(tool) => fitting::arguments_given(given, &tool.input_schema),
                            None => given,
                        },
                    });
                }
                other => {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!("unexpected step {other:?}"),
                    ));
                }
            }
        }
        let finish_reason = finish.unwrap_or(if calls.is_empty() {
            FinishReason::Stop
        } else {
            FinishReason::ToolCall
        });
        let (reasoning_state, reasoning_unkept) =
            self.kept(steps, &calls, &usage, (thoughts, signed));
        let mut items = Vec::new();
        if self.request.output_schema.is_some() && finish_reason == FinishReason::Stop {
            // One that does not parse stays text, and the loop records the missing
            // value.
            match serde_json::from_str::<Value>(text.trim()) {
                Ok(value) => items.push(InferenceOutputItem::StructuredOutput {
                    value: match &self.request.output_schema {
                        Some(schema) => fitting::without_absent(value, schema),
                        None => value,
                    },
                }),
                Err(_) => items.push(InferenceOutputItem::AssistantText { text }),
            }
        } else if !text.is_empty() {
            items.push(InferenceOutputItem::AssistantText { text });
        }
        items.extend(calls.into_iter().map(InferenceOutputItem::ToolCall));
        let lost = &self.sending.lost;
        let sent = self.sending.carried + lost.thoughts;
        Ok(InferenceResult {
            invocation_id: self.request.invocation_id,
            items,
            finish_reason,
            usage,
            provider_request_id: self.request_id.clone(),
            provider_response_id: id.map(str::to_owned),
            provider_state: None,
            reasoning_state,
            reasoning_carried: (sent > 0).then(|| ReasoningCarried {
                sent,
                withheld: vec![lost.why.clone(); lost.thoughts],
                let_go: lost.responses.clone(),
            }),
            reasoning_unkept,
            learned: lost.learned,
            unfinished,
            allowances: Vec::new(),
            reached: None,
            found: None,
        })
    }

    /// What the answer of `steps` leaves for the turn's next call, or why it leaves
    /// none.
    fn kept(
        &self,
        steps: Vec<Value>,
        calls: &[ToolCall],
        usage: &Usage,
        (thoughts, signed): (usize, bool),
    ) -> (Option<ReasoningState>, Option<ReasoningUnkept>) {
        if !self.sending.keep {
            return (None, None);
        }
        let counted = usage.thinking_tokens;
        let unkept = if thoughts == 0 {
            Some(ReasoningUnkept::Absent { counted })
        } else if !signed {
            Some(ReasoningUnkept::Unencrypted)
        } else if calls.is_empty() {
            Some(ReasoningUnkept::NotBeforeACall)
        } else {
            None
        };
        // What came with a thought it did not sign, or that would be sent back with
        // what is never sent, goes back as text.
        let mark = self
            .request
            .mark
            .as_ref()
            .map(crate::contract::ElementMark::as_str);
        if thoughts > 0 && !signed || steps.iter().any(|step| holds_what_is_not_sent(step, mark)) {
            return (None, unkept);
        }
        let named = calls
            .iter()
            .filter_map(|call| crate::wire::wire_name(&call.name))
            .collect();
        (
            ReasoningState::of_whole(steps, named, counted.unwrap_or_default()),
            unkept,
        )
    }
}

/// The arguments of a call's step as JSON text: what came of them, where they did
/// not come whole.
fn arguments_of(step: &Value) -> String {
    match &step["arguments"] {
        Value::String(part) => part.clone(),
        Value::Null => "{}".to_owned(),
        whole => whole.to_string(),
    }
}

/// `earlier`, the steps of an answer that was cut off, and `steps`, those it went on
/// with: a call cut inside its arguments joined to the rest of them.
fn joined(earlier: &[Value], mut steps: Vec<Value>) -> Vec<Value> {
    let mut all = earlier.to_vec();
    let cut = all
        .last()
        .filter(|last| last["type"] == "function_call" && last["arguments"].is_string())
        .map(arguments_of);
    if let Some(begun) = cut
        && let Some(rest) = steps.first().filter(|next| next["type"] == "function_call")
    {
        let whole = format!("{begun}{}", arguments_of(rest));
        if let Some(last) = all.last_mut() {
            last["arguments"] = serde_json::from_str(&whole).unwrap_or(Value::String(whole));
        }
        steps.remove(0);
    }
    all.extend(steps);
    all
}

/// The usage an interaction reports, in [`Usage`]'s terms: what was read from the
/// cache apart, and thoughts within the output, as they are billed.
///
/// Google does not say what it wrote to its cache, so what it did not read there is
/// counted as written, unless it was told to write none (`uncached`) or the prompt
/// is shorter than it keeps. The tier it says served the call prices it.
pub(crate) fn usage_of(usage: &Value, tier: Option<&str>, uncached: bool) -> Usage {
    let count = |field: &str| usage[field].as_u64();
    let input = count("total_input_tokens")
        .unwrap_or(0)
        .saturating_add(count("total_tool_use_tokens").unwrap_or(0));
    let cached = count("total_cached_tokens");
    let fresh = input.saturating_sub(cached.unwrap_or(0));
    let written = !uncached && input >= CACHED_FROM;
    let thought = count("total_thought_tokens");
    Usage {
        input_tokens: if written { 0 } else { fresh },
        output_tokens: count("total_output_tokens")
            .unwrap_or(0)
            .saturating_add(thought.unwrap_or(0)),
        reasoning_tokens: None,
        thinking_tokens: thought,
        cached_input_tokens: cached,
        cache_write_tokens: written.then_some(fresh),
        lasting_cache_write_tokens: None,
        sound_millis: None,
        price_percent: match tier {
            Some("flex") => Some(50),
            Some("priority") => Some(180),
            _ => None,
        },
        cost_micros: None,
        provider_reported: usage.is_object(),
        cost_source: None,
        searches: None,
    }
}

/// A point of a stream its provider goes on from.
struct Checkpoint {
    steps: Vec<Value>,
    token: String,
    usage: Usage,
}

/// The Interactions API's stream, read into its answer (module docs).
struct InteractionStream {
    answer: Answer,
    /// When the provider says its answer began, by its own clock.
    date: Option<Timestamp>,
    began: tokio::time::Instant,
    /// Each step so far, by its place in the answer.
    steps: BTreeMap<u64, Value>,
    /// The arguments of each call that has not ended, as far as they came.
    arguments: HashMap<u64, String>,
    /// What it last said it used.
    usage: Option<Usage>,
    checkpoint: Option<Checkpoint>,
    /// Whether any of its thinking was shown, so that what follows begins a
    /// paragraph of its own.
    summarized: bool,
}

impl InteractionStream {
    /// Every step so far, a call that has not ended with what came of its
    /// arguments as text.
    fn so_far(&self) -> Vec<Value> {
        self.steps
            .iter()
            .map(|(at, step)| match self.arguments.get(at) {
                Some(part) => {
                    let mut step = step.clone();
                    step["arguments"] = Value::String(part.clone());
                    step
                }
                None => step.clone(),
            })
            .collect()
    }

    fn reported(&self, usage: &Value) -> Option<Usage> {
        usage.is_object().then(|| {
            usage_of(
                usage,
                None,
                self.answer.sending.body.get("cache_control").is_some(),
            )
        })
    }

    /// A step that began, which may hold some of itself already.
    fn begun(&mut self, at: u64, step: Value, out: &mut Vec<StreamEvent>) {
        match step["type"].as_str().unwrap_or_default() {
            "model_output" => {
                for part in step["content"].as_array().into_iter().flatten() {
                    if let Some(text) = part["text"].as_str().filter(|text| !text.is_empty()) {
                        out.push(StreamEvent::TextDelta {
                            text: text.to_owned(),
                        });
                    }
                }
            }
            "thought" => {
                for part in step["summary"].as_array().into_iter().flatten() {
                    self.summary(part, out);
                }
            }
            "function_call" => {
                // Whole already, or to come in pieces.
                let empty = step["arguments"].as_object().is_none_or(Map::is_empty);
                if empty {
                    self.arguments.insert(at, String::new());
                }
            }
            _ => {}
        }
        self.steps.insert(at, step);
    }

    /// A part of a summary of its thinking: shown, and kept nowhere.
    fn summary(&mut self, part: &Value, out: &mut Vec<StreamEvent>) {
        let Some(text) = part["text"].as_str().filter(|text| !text.is_empty()) else {
            return;
        };
        let first = !std::mem::replace(&mut self.summarized, true);
        out.push(StreamEvent::ReasoningSummaryDelta {
            text: if first {
                text.to_owned()
            } else {
                format!("\n\n{text}")
            },
        });
    }

    /// What `delta` adds to the step at `at`.
    fn added(&mut self, at: u64, delta: &Value, out: &mut Vec<StreamEvent>) {
        let kind = delta["type"].as_str().unwrap_or_default();
        if kind == "thought_summary" {
            self.summary(&delta["content"], out);
            return;
        }
        let Some(step) = self.steps.get_mut(&at) else {
            return;
        };
        match kind {
            "text" => {
                let text = delta["text"].as_str().unwrap_or_default();
                if !step["content"].is_array() {
                    step["content"] = json!([]);
                }
                if let Some(content) = step["content"].as_array_mut() {
                    match content.last_mut().and_then(|part| part.get_mut("text")) {
                        Some(Value::String(so_far)) => so_far.push_str(text),
                        _ => content.push(json!({ "type": "text", "text": text })),
                    }
                }
                out.push(StreamEvent::TextDelta {
                    text: text.to_owned(),
                });
            }
            "thought_signature" => step["signature"] = delta["signature"].clone(),
            "arguments_delta" => {
                let part = delta["arguments"].as_str().unwrap_or_default();
                self.arguments.entry(at).or_default().push_str(part);
                out.push(StreamEvent::ToolCallDelta {
                    call_id: step["id"].as_str().unwrap_or_default().to_owned(),
                    arguments: part.to_owned(),
                });
            }
            _ => {}
        }
        // A step may be signed whatever it is.
        if kind != "thought_signature"
            && let Some(signature) = delta.get("signature").filter(|s| s.is_string())
        {
            step["signature"] = signature.clone();
        }
    }

    /// The step at `at` ended: a call's arguments are whole.
    fn stopped(&mut self, at: u64, out: &mut Vec<StreamEvent>) {
        let given = self.arguments.remove(&at);
        let Some(step) = self.steps.get_mut(&at) else {
            return;
        };
        if step["type"] != "function_call" {
            return;
        }
        if let Some(given) = given {
            step["arguments"] = if given.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&given).unwrap_or(Value::String(given))
            };
        }
        if let Some(name) = step["name"]
            .as_str()
            .and_then(|name| self.answer.sending.names.get(name))
        {
            out.push(StreamEvent::ToolCallCompleted(ToolCall {
                call_id: step["id"].as_str().unwrap_or_default().to_owned(),
                name: name.clone(),
                arguments: arguments_of(step),
            }));
        }
    }

    /// `error`, which ended the stream, with what is known of what it cost: before
    /// anything came, nothing; where the answer was stopped for safety, what it was
    /// sent; and otherwise as much as it may have thought, which nothing says.
    fn failed(&self, error: &Value) -> ProviderError {
        let failed = said(error, self.date);
        if failed.class == ErrorClass::Timeout
            && self.steps.values().all(|step| step["type"] == "thought")
            && self.began.elapsed() + Duration::from_secs(60) >= LONGEST_CALL
        {
            return too_long(failed);
        }
        if self.steps.is_empty() {
            return failed.reported();
        }
        match self.usage {
            Some(usage) if failed.class == ErrorClass::SafetyRefusal => {
                failed.with_usage(usage).reported()
            }
            Some(usage) => failed.with_usage(usage),
            None => failed,
        }
    }
}

/// `error`, of a call that thought for as long as Google lets one go on and wrote
/// nothing: asked for again as it was, it would end the same.
fn too_long(mut error: ProviderError) -> ProviderError {
    error.message = format!(
        "Google ends a call after {} minutes, and this one was still thinking: ask for less, or \
         lower its level of reasoning ({})",
        LONGEST_CALL.as_secs() / 60,
        error.message
    );
    error.should_retry = Some(false);
    error
}

impl crate::sse::Assembler for InteractionStream {
    /// One that says where to go on from carries the whole of what was written.
    const MOST: usize = crate::http::MAX_RESPONSE_BYTES;

    fn usage_so_far(&self) -> Option<Usage> {
        self.usage
    }

    fn so_far(&self) -> Option<Arrived> {
        let mut arrived = Arrived::default();
        for (at, step) in &self.steps {
            match step["type"].as_str().unwrap_or_default() {
                "model_output" => {
                    for part in step["content"].as_array().into_iter().flatten() {
                        arrived
                            .text
                            .push_str(part["text"].as_str().unwrap_or_default());
                    }
                }
                "function_call" if !self.arguments.contains_key(at) => {
                    let name = step["name"]
                        .as_str()
                        .and_then(|name| self.answer.sending.names.get(name));
                    if let Some(name) = name.filter(|_| step["arguments"].is_object()) {
                        arrived.calls.push(ToolCall {
                            call_id: step["id"].as_str().unwrap_or_default().to_owned(),
                            name: name.clone(),
                            arguments: arguments_of(step),
                        });
                    }
                }
                _ => {}
            }
        }
        arrived.any()
    }

    fn goes_on(&mut self) -> Option<InferenceResult> {
        let at = self.checkpoint.take()?;
        self.answer
            .made(
                at.steps.clone(),
                at.usage,
                Some(FinishReason::Length),
                Some((at.steps, at.token)),
                None,
            )
            .ok()
    }

    fn event(
        &mut self,
        event: crate::sse::SseEvent,
    ) -> Result<crate::sse::Assembled, ProviderError> {
        let mut out = crate::sse::Assembled::default();
        // The stream's last word is no event of the answer's.
        if event.data.trim() == "[DONE]" {
            return Ok(out);
        }
        let mut data: Value = serde_json::from_str(&event.data).map_err(|_| {
            ProviderError::new(ErrorClass::Unknown, "a streamed event that is not JSON")
        })?;
        let kind = data["event_type"]
            .as_str()
            .or(event.event.as_deref())
            .unwrap_or_default()
            .to_owned();
        let at = data["index"].as_u64().unwrap_or(0);
        for said in [&data["metadata"]["total_usage"], &data["usage"]] {
            if let Some(usage) = self.reported(said) {
                self.usage = Some(usage);
                out.events.push(StreamEvent::UsageUpdate(usage));
            }
        }
        match kind.as_str() {
            "interaction.status_update" => {
                if let Some(token) = data["continuation_token"].as_str() {
                    self.checkpoint = Some(Checkpoint {
                        steps: self.so_far(),
                        token: token.to_owned(),
                        usage: self.usage.unwrap_or_default(),
                    });
                }
            }
            "step.start" => self.begun(at, data["step"].take(), &mut out.events),
            "step.delta" => {
                let delta = data["delta"].take();
                self.added(at, &delta, &mut out.events);
            }
            "step.stop" => self.stopped(at, &mut out.events),
            "interaction.completed" => {
                let interaction = data["interaction"].take();
                let result =
                    self.answer
                        .read(&interaction, self.so_far(), self.checkpoint.as_ref())?;
                out.events.push(StreamEvent::UsageUpdate(result.usage));
                out.done = Some(result);
            }
            "error" => return Err(self.failed(&data["error"])),
            // An event named since says nothing this adapter reads.
            _ => {}
        }
        Ok(out)
    }

    fn ended(self) -> Result<InferenceResult, ProviderError> {
        let error = crate::sse::cut_short();
        Err(
            if self.steps.values().all(|step| step["type"] == "thought")
                && self.began.elapsed() + Duration::from_secs(60) >= LONGEST_CALL
            {
                too_long(error)
            } else {
                error
            },
        )
    }
}

/// An error the API gave, by its code and its words; `date` is the provider's clock,
/// where a day's limit is counted from.
fn said(error: &Value, date: Option<Timestamp>) -> ProviderError {
    classed(error, None, date)
}

/// As [`said`], of a response of HTTP `status` where it came as one.
fn classed(error: &Value, status: Option<u16>, date: Option<Timestamp>) -> ProviderError {
    let code = error["code"].as_str().unwrap_or_default();
    let message = bounded(error["message"].as_str().unwrap_or_default());
    if crate::codes::google_wrote_badly(code) {
        return ProviderError::written_badly(format!(
            "the model wrote an answer its provider could not read ({code}): {message}"
        ))
        .with_provider_code(code);
    }
    let known = crate::codes::known(
        status.unwrap_or(400),
        crate::codes::google(code, &message).or_else(|| by_words(&message)),
        &message,
    );
    let class = known.map_or_else(
        || status.map_or(ErrorClass::Unknown, status_class),
        |(class, _)| class,
    );
    let told = crate::codes::before(known.map_or("", |(_, said)| said), &message);
    let told = if told.is_empty() {
        "no message".to_owned()
    } else {
        told
    };
    let mut normalized = ProviderError::new(
        class,
        match status {
            Some(status) => format!("{told} ({status})"),
            None => told,
        },
    );
    if !code.is_empty() {
        normalized = normalized.with_provider_code(code);
    }
    if code == "quota_exceeded"
        && let Some(now) = date
    {
        let left = crate::codes::until_googles_midnight(now);
        normalized =
            normalized.with_retry_after_ms(u64::try_from(left.as_millis()).unwrap_or(u64::MAX));
    }
    normalized
}

/// What an error of a code that covers several causes is, by its words: a tool's
/// schema, which another deployment may take.
fn by_words(message: &str) -> Option<crate::codes::Coded> {
    let said = message.to_lowercase();
    (said.contains("schema")
        && ["tools[", "function_declaration", "parameters"]
            .iter()
            .any(|word| said.contains(word)))
    .then_some((ErrorClass::InvalidToolSchema, ""))
}

/// A response that was no answer, normalized: an error status, which the provider
/// does not bill.
pub(crate) fn error_from(response: &HttpResponse) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    // An error raised before the API reads a request comes in a list.
    let error = body
        .get("error")
        .or_else(|| body.get(0).and_then(|first| first.get("error")))
        .unwrap_or(&Value::Null);
    if response.status == 401 && !error.is_object() {
        return ProviderError::new(
            ErrorClass::Authentication,
            crate::error::REFUSED_WITHOUT_ANSWER,
        )
        .reported();
    }
    let date = response.header("date").and_then(crate::codes::http_date);
    let mut normalized = classed(error, Some(response.status), date);
    let hints = crate::codes::Hints::of(response);
    // What the provider says of trying again stands before what a day's end says.
    let (retry, after) = (normalized.should_retry, normalized.retry_after_ms);
    normalized = hints.on(normalized);
    normalized.should_retry = normalized.should_retry.or(retry);
    normalized.retry_after_ms = normalized.retry_after_ms.or(after);
    normalized.reported()
}

/// The class of a failure with HTTP `status` that neither a code nor the words said
/// more of.
const fn status_class(status: u16) -> ErrorClass {
    match status {
        400 | 413 | 416 | 422 => ErrorClass::InvalidRequest,
        401 => ErrorClass::Authentication,
        402 => ErrorClass::Billing,
        403 => ErrorClass::Authorization,
        404 => ErrorClass::NotFound,
        408 | 504 => ErrorClass::Timeout,
        429 => ErrorClass::RateLimit,
        501 => ErrorClass::UnsupportedParameter,
        502 | 503 => ErrorClass::Overloaded,
        409 | 500..=599 => ErrorClass::ProviderInternal,
        _ => ErrorClass::Unknown,
    }
}

/// `body`, an interaction's, as Google's count of a prompt takes one: the shape of
/// its older API, each step a turn's part.
fn to_count(model: &str, body: &Value) -> Value {
    let part = |part: &Value| match part["type"].as_str() {
        Some("image") => json!({
            "inlineData": { "mimeType": part["mime_type"], "data": part["data"] }
        }),
        _ => json!({ "text": part["text"] }),
    };
    let mut contents: Vec<Value> = Vec::new();
    for step in body["input"].as_array().into_iter().flatten() {
        let (role, parts): (&str, Vec<Value>) = match step["type"].as_str().unwrap_or_default() {
            "thought" => (
                "model",
                vec![json!({ "text": "", "thoughtSignature": step["signature"] })],
            ),
            "function_call" => (
                "model",
                vec![json!({
                    "functionCall": { "name": step["name"], "args": step["arguments"] }
                })],
            ),
            "function_result" => {
                let mut given = vec![json!({
                    "functionResponse": {
                        "name": step["name"],
                        "response": { "result": match &step["result"] {
                            Value::Array(parts) => parts[0]["text"].clone(),
                            whole => whole.clone(),
                        } },
                    }
                })];
                let shown = step["result"].as_array().into_iter().flatten().skip(1);
                given.extend(shown.map(part));
                ("user", given)
            }
            "model_output" => (
                "model",
                step["content"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(part)
                    .collect(),
            ),
            _ => (
                "user",
                step["content"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(part)
                    .collect(),
            ),
        };
        match contents.last_mut() {
            Some(last) if last["role"] == role => {
                if let Some(held) = last["parts"].as_array_mut() {
                    held.extend(parts);
                }
            }
            _ => contents.push(json!({ "role": role, "parts": parts })),
        }
    }
    let mut asked = json!({ "model": format!("models/{model}"), "contents": contents });
    if let Some(system) = body["system_instruction"].as_str() {
        asked["systemInstruction"] = json!({ "parts": [{ "text": system }] });
    }
    if let Some(tools) = body["tools"].as_array() {
        let declared: Vec<Value> = tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool["name"],
                    "description": tool["description"],
                    "parametersJsonSchema": tool["parameters"],
                })
            })
            .collect();
        asked["tools"] = json!([{ "functionDeclarations": declared }]);
    }
    json!({ "generateContentRequest": asked })
}

impl GoogleAdapter {
    /// The most bytes of documents a call carries: Google Cloud's pages name no more for
    /// those than for anything else.
    fn document_bytes(&self) -> u64 {
        if crate::places::cloud(&self.deployment.endpoint).is_some() {
            FILE_BYTES
        } else {
            DOCUMENT_BYTES
        }
    }
}

#[async_trait]
impl ProviderAdapter for GoogleAdapter {
    fn name(&self) -> &str {
        "google"
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::Google
    }

    fn attached_bytes(&self) -> u64 {
        self.document_bytes()
    }

    fn attached_beside_documents(&self) -> u64 {
        FILE_BYTES
    }

    fn costs_at_most(&self, speed: Option<oath_core::inference::Speed>) -> u32 {
        self.asks.costs_at_most(speed, crate::serving::Wire::Google)
    }

    fn serves_for_less(&self) -> bool {
        self.asks.serves_for_less()
    }

    fn speeds(&self) -> &'static [oath_core::inference::Speed] {
        self.asks.speeds(crate::serving::Wire::Google)
    }

    fn files_taken(&self) -> crate::files::FilesTaken {
        let most = |kinds, tokens, bytes| crate::files::Most {
            kinds,
            tokens,
            bytes,
            pages: 1_000,
            // What it hears in a prompt is hours; what fits a request is less.
            millis: 9 * 60 * 60 * 1_000,
        };
        let taken = crate::files::FilesTaken {
            pdf: Some(most(crate::files::PDF, PAGE_TOKENS, self.document_bytes())),
            office: Some(most(OFFICE, PAGE_TOKENS, self.document_bytes())),
            sound: Some(most(SOUNDS, SOUND_TOKENS, FILE_BYTES)),
            video: Some(most(VIDEOS, FRAME_TOKENS + SOUND_TOKENS, FILE_BYTES)),
            heard_in_all: None,
            parts: true,
            cites: false,
        };
        self.files
            .within(taken.of(&self.deployment.constraints.supported_modalities))
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        let takes = *self.takes();
        let sending = self.rendered(request, Images::Measured, takes, true)?;
        // Carried thoughts by what they hold, never by their signatures.
        Ok(measured(
            request,
            &sending.body,
            |text| self.estimate_text_tokens(text),
            |attachment| self.estimate_attachment_tokens(attachment),
        )
        .saturating_add(sending.carried_tokens))
    }

    async fn count_input_tokens(&self, request: &InferenceRequest) -> Option<u64> {
        if !self.counts.load(Ordering::Relaxed) {
            return None;
        }
        // The count is asked beside the endpoint, of its model.
        let base = self.deployment.endpoint.strip_suffix("/interactions")?;
        let model = &self.deployment.model;
        // A count is asked of the older API, which knows no part of a file: files are
        // counted by what is in them, and the rest by Google.
        let (request, files) = crate::files::apart(&self.files.carried(request));
        let request = &request;
        let files = files.iter().fold(0_u64, |all, file| {
            all.saturating_add(self.estimate_attachment_tokens(file))
        });
        let prepared = crate::scale::prepare_off_executor(request, self.image_target())
            .await
            .ok()?;
        let takes = *self.takes();
        let sending = self
            .rendered(request, Images::Sent(&prepared), takes, true)
            .ok()?;
        let mut body = to_count(model, &sending.body);
        // Google Cloud counts what the older API there is asked, with nothing around it.
        let url = if crate::places::cloud(&self.deployment.endpoint).is_some() {
            if let Some(whole) = body.get_mut("generateContentRequest") {
                body = whole.take();
            }
            format!("{base}/publishers/google/models/{model}:countTokens")
        } else {
            format!("{base}/models/{model}:countTokens")
        };
        let call = self.call(&url, &body, request).ok()?;
        crate::wire::counted(
            &self.access,
            self.transport.as_ref(),
            call,
            "totalTokens",
            request,
            &self.counts,
        )
        .await
        .map(|counted| counted.saturating_add(files))
    }

    fn estimate_attachment_tokens(&self, attachment: &oath_core::context::Attachment) -> u64 {
        if let Some(whole) = &attachment.whole {
            let page = if attachment.closely {
                2 * PAGE_TOKENS
            } else {
                PAGE_TOKENS
            };
            let second = match attachment.modality {
                oath_core::inference::Modality::Video => {
                    // A frame a second unless it is asked for more, and its sound.
                    let frames = u64::from(whole.part.frames.unwrap_or(1_000));
                    (FRAME_TOKENS * frames).div_ceil(1_000) + SOUND_TOKENS
                }
                _ => SOUND_TOKENS,
            };
            return crate::files::estimated(whole, page, second);
        }
        if attachment.closely {
            CLOSELY_TOKENS
        } else {
            IMAGE_TOKENS
        }
    }

    /// **Provisional**, as the first adapter's.
    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.len() as u64).div_ceil(3)
    }

    fn natively_represents(&self, schema: &Value) -> bool {
        self.deployment.constraints.supports_structured_output
            && !self.refused.holds(schema)
            && fitting::fitted(schema, &fitting::GOOGLE).is_some()
    }

    fn takes_state_of(&self, other: oath_core::inference::ProviderKind) -> bool {
        // Google reads what another of its models thought where it can, and passes
        // over it where it cannot.
        other == oath_core::inference::ProviderKind::Google
    }

    fn state_goes_back_whole(&self) -> bool {
        true
    }

    async fn invoke(&self, request: InferenceRequest) -> Result<InferenceResult, ProviderError> {
        // Streamed all the same, and read whole.
        use futures_util::StreamExt as _;
        let mut stream = self.stream(request).await?;
        while let Some(event) = stream.next().await {
            if let StreamEvent::Completed(result) = event? {
                return Ok(*result);
            }
        }
        Err(crate::sse::cut_short())
    }

    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, ProviderError> {
        self.answered(&request).await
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
