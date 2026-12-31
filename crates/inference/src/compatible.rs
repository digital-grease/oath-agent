//! The generic adapter for servers that speak the Chat Completions wire
//! format: vLLM, Ollama, llama.cpp's server, SGLang, LM Studio and the like.
//!
//! It is a wire format, not a provider, so it assumes nothing from a name: a
//! server that speaks it may lack tool calls, structured output, a reasoning
//! control or a usage report. It sends a tool or a schema only where the
//! deployment declares the capability, a reasoning effort only where the
//! deployment declares levels beyond `OFF`, and reads usage only where the
//! server reports it, recording none as the provider's otherwise.
//!
//! It is held to the rules the first two adapters are: the deployment is the
//! host's; a credential, where the deployment names one, is resolved per call
//! and goes nowhere but the `Authorization` header; and the transport refuses
//! plain HTTP beyond loopback unless the deployment's operator confined it to
//! this host's network with `local_network`, in which case every connection
//! it makes is to an address there and nowhere else.
//!
//! Rendering is the harness's: the system policy and the agent contract as a
//! `system` message, everything else as one `user` message, and the turn's calls
//! after it as `tool_calls` and `tool` messages, at every level its model
//! reasons at. The reasoning an answer's calls came with goes back with them
//! for the rest of the turn, in the field its server gave it in: some servers
//! refuse a call without it, and one whose model has no use for it drops it in
//! its template. A server that refuses either is sent the call again without
//! it, and neither again (`without`). Nothing is kept at the server between
//! calls. An image `artifact.view` shows the model makes
//! that message's content a list of parts, the image an `image_url` data URL
//! right after the text of the result that showed it, to a deployment that
//! declares `IMAGE`: the format's tool messages carry text alone, and the
//! result is in the user message. An image past the native long edge its
//! deployment's model declares is scaled to it ([`crate::scale`]); with none
//! declared nothing is scaled: a server's model is whatever its operator loads,
//! and only they know its edge.
//!
//! # Streaming
//!
//! The answer is read as the format streams it, a chunk an event: content and a
//! tool call's arguments as they arrive, and at `[DONE]` the message rebuilt
//! from its chunks and read by the same code as a whole answer. Usage is asked
//! for with the format's `stream_options.include_usage`, and a server that
//! reports none is recorded as reporting none, as a whole answer without usage
//! is. A server that ends its body after a finish reason without `[DONE]` has
//! still answered.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use oath_core::ids::InvocationId;
use oath_core::inference::{
    FinishReason, ModelConstraints, ReasoningIntensity, ServingNote, Usage,
};
use serde_json::{Value, json};

use crate::contract::{
    Arrived, InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream,
    ProviderAdapter, ReasoningCarried, ReasoningState, StreamEvent, ToolCall,
};
use crate::credential::{CredentialBinding, CredentialResolver};
use crate::error::{ErrorClass, ProviderError};
use crate::fitting;
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::wire::{
    Answered, Images, Pairing, Part, Rendered, answers, bounded, measured, reach, reached_through,
    refused_as_asked, split, tool_names, transport_error,
};

/// How long one call answered whole may take, and a streamed one to begin,
/// when the deployment names no limit.
///
/// **Provisional.** A local model on modest hardware answers slowly, and its
/// first call may load it; ten minutes bounds a hung server without cutting
/// off a slow one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// One configured compatible deployment, as the operator declared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibleDeployment {
    /// The model name the server is asked for.
    pub model: String,
    /// The full URL of the server's chat completions endpoint.
    pub endpoint: String,
    /// What the operator declares the model and server can do.
    pub constraints: ModelConstraints,
    /// The credential the deployment uses, if its server asks for one.
    pub binding: Option<CredentialBinding>,
    /// How long one call may take.
    pub timeout: Duration,
    /// Where its calls may connect: this host's network alone where its
    /// operator set `local_network`.
    pub reach: Reach,
    /// Fields its operator has every request carry: `request`.
    pub request: serde_json::Map<String, Value>,
}

/// The compatible adapter.
///
/// `Debug` is written by hand, as the first two adapters' are, so no
/// credential source can leak material through a log line about it.
pub struct CompatibleAdapter {
    deployment: CompatibleDeployment,
    resolver: Arc<dyn CredentialResolver>,
    transport: Arc<dyn HttpTransport>,
    inflight: Arc<Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>>,
    bounds: crate::sse::StreamBounds,
    /// What its server takes, as far as it has refused anything.
    takes: Mutex<Takes>,
    /// The schemas its server refused.
    refused: fitting::Refused,
    /// What its server was found to take of files.
    files: crate::files::Refusals,
}

impl std::fmt::Debug for CompatibleAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompatibleAdapter")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl CompatibleAdapter {
    /// An adapter for `deployment`, resolving any credential through
    /// `resolver` and sending through `transport`.
    #[must_use]
    pub fn new(
        deployment: CompatibleDeployment,
        resolver: Arc<dyn CredentialResolver>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            deployment,
            resolver,
            transport,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            bounds: crate::sse::StreamBounds::default(),
            takes: Mutex::new(Takes::ALL),
            refused: fitting::Refused::default(),
            files: crate::files::Refusals::default(),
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
    pub const fn deployment(&self) -> &CompatibleDeployment {
        &self.deployment
    }

    /// The request body for `request`, and the map from rendered tool names
    /// back to the catalogue's.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorClass::UnsupportedParameter`] for what this deployment
    /// does not declare it can carry: attachments, tools, a schema, or a
    /// reasoning level; and [`ErrorClass::InvalidToolSchema`] for tool names
    /// that cannot be rendered distinctly.
    pub fn render(
        &self,
        request: &InferenceRequest,
    ) -> Result<(Value, HashMap<String, String>), ProviderError> {
        // Prepared on the calling thread: a caller of this is not on the
        // async executor, where the adapter's own calls prepare off it.
        let prepared = crate::scale::prepare_here(request, self.image_target());
        self.render_with(request, Images::Sent(&prepared), self.takes())
            .map(|rendering| (rendering.body, rendering.names))
    }

    /// Whether an answer's reasoning is kept for the turn's next call.
    fn keeps(&self, request: &InferenceRequest) -> bool {
        request.keeps_reasoning && self.takes().carries
    }

    /// What its server takes, as far as it has refused anything.
    fn takes(&self) -> Takes {
        *self
            .takes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What a call's images are scaled to: the native edge its model
    /// declares alone, this API documenting no bound on many images.
    fn image_target(&self) -> crate::scale::Target {
        crate::scale::target_for(&self.deployment.constraints, None)
    }

    /// As [`Self::render`], its images written as their call prepared them
    /// or, to be measured, left empty, sending what `takes` says its server
    /// takes. A request it cannot render is never sent.
    fn render_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        takes: Takes,
    ) -> Result<Rendering, ProviderError> {
        self.rendered_with(request, images, takes)
            .map_err(ProviderError::not_sent)
    }

    /// [`Self::render_with`]'s rendering, its failures not yet marked.
    fn rendered_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        takes: Takes,
    ) -> Result<Rendering, ProviderError> {
        // A turn's calls go as the wire's own `tool_calls` and `tool`
        // messages, at every level its model reasons at; to a server that
        // refused them so while its model reasons, each result is headed by
        // its call in the user message instead.
        let reasons = request.reasoning != ReasoningIntensity::Off;
        let pairing = if reasons && !takes.pairs {
            Pairing::Text
        } else {
            Pairing::Native
        };
        let rendered = split(request, &self.deployment.constraints, images, pairing)?;
        let constraints = &self.deployment.constraints;
        if !request.tools.is_empty() && !constraints.supports_tools {
            return Err(ProviderError::new(
                ErrorClass::UnsupportedParameter,
                "this deployment does not declare tool calls",
            ));
        }
        let (tools, names) = tool_names(request)?;
        let max_tokens = request
            .max_output_tokens
            .unwrap_or(constraints.output_limit)
            .min(constraints.output_limit);

        // An image goes with the text of the result that showed it as an
        // `image_url` part of a user message, a data URL of its bytes: in the
        // user message where its result is there, and where its result goes as
        // a tool message, which carries text alone in this wire format, in a
        // user message after its answer's tool messages. With none, the user
        // message's content is the one string it always was.
        let content = match rendered.text_only() {
            Some(text) => Value::String(text.to_owned()),
            None => Value::Array(
                rendered
                    .user
                    .iter()
                    .map(|part| match part {
                        Part::Text(text) => json!({ "type": "text", "text": text }),
                        shows => shown_part(shows),
                    })
                    .collect(),
            ),
        };
        let Rendered {
            system,
            pairs,
            words,
            ..
        } = rendered;
        let mut messages = Vec::new();
        if !system.is_empty() {
            messages.push(json!({ "role": "system", "content": system.join("\n\n") }));
        }
        messages.push(json!({ "role": "user", "content": content }));
        // Each answer's calls as an assistant message of its `tool_calls`,
        // then a `tool` message for what each returned. With them goes the
        // reasoning that led to them, in the field it came in, where the turn
        // kept that answer's: some servers refuse a call without it, and a
        // server's template drops what its model has no use for.
        let paired = !pairs.is_empty();
        let mut carried = Vec::new();
        for answer in answers(&pairs) {
            let names: Vec<&str> = answer.iter().map(|pair| pair.name.as_str()).collect();
            let kept = answer
                .first()
                .filter(|_| takes.carries && request.keeps_reasoning)
                .and_then(|first| request.carried_for(first.response))
                .and_then(|kept| kept.state.order(&names).map(|order| (kept, order)));
            let ordered: Vec<_> = match &kept {
                Some((_, order)) => order.iter().map(|&at| &answer[at]).collect(),
                None => answer.iter().collect(),
            };
            let calls: Vec<Value> = ordered
                .iter()
                .map(|pair| {
                    json!({
                        "id": pair.call_id,
                        "type": "function",
                        "function": { "name": pair.name, "arguments": pair.arguments },
                    })
                })
                .collect();
            // What the model wrote beside them, and an empty content rather than
            // none: some servers require the key, and every one takes it empty
            // beside `tool_calls`.
            let written = answer
                .first()
                .and_then(|pair| words.get(&pair.response))
                .map_or("", String::as_str);
            let mut said = json!({ "role": "assistant", "content": written, "tool_calls": calls });
            if let Some((kept, _)) = kept.filter(|(kept, _)| kept.fits) {
                for (field, reasoning) in kept.state.items().filter_map(Value::as_object).flatten()
                {
                    said[field] = reasoning.clone();
                }
                carried.push(kept.response);
            }
            messages.push(said);
            let mut shown: Vec<Value> = Vec::new();
            for pair in ordered {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": pair.call_id,
                    "content": pair.output,
                }));
                if !pair.images.is_empty() {
                    shown.push(json!({
                        "type": "text",
                        "text": format!("What call {} showed:", pair.call_id),
                    }));
                }
                shown.extend(pair.images.iter().map(shown_part));
            }
            if !shown.is_empty() {
                messages.push(json!({ "role": "user", "content": shown }));
            }
        }
        let mut body = json!({
            "model": self.deployment.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "stream": false,
        });
        let mut strict = false;
        if !tools.is_empty() {
            body["tools"] = Value::Array(
                tools
                    .into_iter()
                    .map(|(rendered, tool)| {
                        // Held to its schema where a server can hold a call to
                        // one, which vLLM does only where it is asked to: without
                        // it, a call its model writes wrong is text to it.
                        let (description, parameters) = fitting::told(&tool);
                        let fitted = takes
                            .strict
                            .then(|| fitting::fitted(&parameters, &fitting::OPENAI))
                            .flatten();
                        let mut function = json!({
                            "name": rendered,
                            "description": description,
                        });
                        match fitted {
                            Some(fitted) => {
                                strict = true;
                                function["parameters"] = fitted;
                                function["strict"] = Value::Bool(true);
                            }
                            None => function["parameters"] = parameters.into_owned(),
                        }
                        json!({ "type": "function", "function": function })
                    })
                    .collect(),
            );
        }
        // A level is sent only where the deployment declares its server takes
        // one, which declaring a level beyond `OFF` says; and a model that reasons
        // unless told not to is told not to, rather than left to think unseen.
        let effort = match request.reasoning {
            ReasoningIntensity::Off => {
                if request.reasons_by_default && takes.none {
                    body["reasoning_effort"] = json!("none");
                }
                None
            }
            ReasoningIntensity::Minimal => Some("minimal"),
            ReasoningIntensity::Low => Some("low"),
            ReasoningIntensity::Medium => Some("medium"),
            ReasoningIntensity::High => Some("high"),
            ReasoningIntensity::Xhigh => Some("xhigh"),
            ReasoningIntensity::Max => Some("max"),
        };
        if let Some(effort) = effort {
            if !constraints.supported_reasoning.contains(&request.reasoning) {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    format!(
                        "this deployment does not declare reasoning level {:?}",
                        request.reasoning
                    ),
                ));
            }
            body["reasoning_effort"] = Value::String(effort.to_owned());
        }
        if let Some(schema) = &request.output_schema {
            let fitted = self
                .natively_represents(schema)
                .then(|| fitting::fitted(schema, &fitting::OPENAI))
                .flatten();
            let Some(schema) = fitted else {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "this deployment does not declare structured output for this schema",
                ));
            };
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": { "name": "result", "schema": schema, "strict": true },
            });
        }
        // What its person has every request carry, beside what the host sets.
        if let Some(own) = body.as_object_mut() {
            own.extend(self.deployment.request.clone());
        }
        let none = body["reasoning_effort"] == "none";
        Ok(Rendering {
            body,
            names,
            none,
            paired: paired && reasons,
            strict,
            carried,
            lost: Lost::default(),
        })
    }

    fn headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, ProviderError> {
        let mut headers = vec![(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )];
        let Some(binding) = &self.deployment.binding else {
            return Ok(headers);
        };
        let secret = binding.resolve(self.resolver.as_ref()).map_err(|e| {
            ProviderError::new(ErrorClass::Authentication, e.to_string()).not_sent()
        })?;
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", secret.expose_to_send()))
            .map_err(|_| {
                ProviderError::new(
                    ErrorClass::Authentication,
                    format!(
                        "credential binding {} holds material that is not a valid header value",
                        binding.name
                    ),
                )
                .not_sent()
            })?;
        bearer.set_sensitive(true);
        headers.push((http::header::AUTHORIZATION, bearer));
        Ok(headers)
    }

    /// What `request` came to, its files left out where the server takes none, or not one
    /// of these.
    async fn answered(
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
        let prepared = crate::scale::prepare_off_executor(request, self.image_target()).await?;
        let mut takes = self.takes();
        let mut learned = takes;
        // What was sent before holding calls to their schemas was given up, and
        // whether that was tried on a server that named nothing.
        let (mut before, mut guessed) = (None, false);
        let mut lost = Lost::default();
        loop {
            let mut rendering = self.render_with(request, Images::Sent(&prepared), takes)?;
            rendering.lost = lost.clone();
            let carried = rendering.carried.clone();
            let used = (rendering.paired, !carried.is_empty(), rendering.strict);
            let none = rendering.none;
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
                    *self
                        .takes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = learned;
                    return Ok(answered);
                }
                Err(error) => error,
            };
            if crate::files::refuses_one(request, &error).is_some() {
                return Err(error);
            }
            // What was left out on a guess is put back where that was not it.
            if let Some(sent) = before.take() {
                (takes, learned) = sent;
            }
            if none && takes.none && refused_as_asked(&error) && error.message.contains("reasoning")
            {
                takes.none = false;
                learned.none = false;
                continue;
            }
            let guess = !guessed;
            let Some((less, for_life)) = without(takes, used, guess, &error) else {
                return Err(self.refused.noting(request.output_schema.as_ref(), error));
            };
            if less.strict != takes.strict && !names_strict(&error) {
                before = Some((takes, learned));
                guessed = true;
            }
            if for_life {
                learned = less;
                if less.pairs != takes.pairs {
                    lost.learned = Some(ServingNote::CallsAsText);
                } else if less.carries != takes.carries {
                    lost.learned = Some(ServingNote::ReasoningNotCarried);
                }
            }
            if takes.carries && !less.carries {
                lost.responses = carried;
                lost.why.clone_from(&error.message);
            }
            takes = less;
        }
    }

    /// Send `rendering`, `request`'s body, unstreamed.
    async fn post(
        &self,
        request: &InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceResult, ProviderError> {
        let kept = Kept::of(&rendering, self.keeps(request));
        let Rendering { body, names, .. } = rendering;
        // Resolved after rendering, so a request this deployment cannot carry
        // never reads the credential at all.
        let headers = self.headers()?;
        let body = serde_json::to_vec(&body).map_err(|e| {
            ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
        })?;
        let response = self
            .transport
            .post(
                &self.deployment.endpoint,
                headers,
                body,
                self.deployment.timeout,
                reach(self.deployment.reach, request),
            )
            .await
            .map_err(transport_error)?;
        reached_through(&response, normalize(request, &response, &names, &kept))
    }
}

/// The fields servers give a model's reasoning in, as text.
const REASONING_TEXT: [&str; 2] = ["reasoning_content", "reasoning"];

/// The field a server that keeps its reasoning in parts gives them in.
const REASONING_PARTS: &str = "reasoning_details";

/// The reasoning `message` holds, each field its server gave it in; nothing
/// where it holds none.
fn reasoning_of(message: &Value) -> Option<Value> {
    let given: serde_json::Map<String, Value> = REASONING_TEXT
        .into_iter()
        .filter(|field| {
            message[*field]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        })
        .chain(
            message[REASONING_PARTS]
                .as_array()
                .filter(|parts| !parts.is_empty())
                .map(|_| REASONING_PARTS),
        )
        .map(|field| (field.to_owned(), message[field].clone()))
        .collect();
    (!given.is_empty()).then_some(Value::Object(given))
}

/// How long `reasoning` is, its fields' names left out.
fn length_of(reasoning: &Value) -> usize {
    reasoning
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, given)| {
            given
                .as_str()
                .map_or_else(|| given.to_string().len(), str::len)
        })
        .sum()
}

/// What this adapter sends that a server may not take: all of it, until the
/// server refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Takes {
    /// The reasoning that led to a turn's calls, back with them.
    carries: bool,
    /// A turn's calls as calls while its model reasons.
    pairs: bool,
    /// That a call be held to its tool's schema.
    strict: bool,
    /// That a model which reasons unless told not to is told not to: a `reasoning_effort` of
    /// `none`.
    none: bool,
}

impl Takes {
    const ALL: Self = Self {
        carries: true,
        pairs: true,
        strict: true,
        none: true,
    };
}

/// What a message shows, as the format takes it: an image by a data URL, a file by its
/// name and one.
fn shown_part(part: &Part) -> Value {
    match part {
        Part::Text(text) => json!({ "type": "text", "text": text }),
        Part::Image {
            media_type, data, ..
        } => json!({
            "type": "image_url",
            "image_url": { "url": format!("data:{media_type};base64,{data}") },
        }),
        Part::File { whole, data, .. } => json!({
            "type": "file",
            "file": {
                "filename": whole.name,
                "file_data": format!("data:{};base64,{data}", whole.essence),
            },
        }),
    }
}

/// Whether `error` is a server that cannot hold a call to its tool's schema,
/// saying so: a refusal, or its own failure to write the schema as a grammar.
fn names_strict(error: &ProviderError) -> bool {
    let said = error.message.to_lowercase();
    if error.class == ErrorClass::InvalidToolSchema {
        return true;
    }
    (refused_as_asked(error) || matches!(error.class, ErrorClass::ProviderInternal))
        && ["strict", "grammar", "structural", "guided", "tools["]
            .iter()
            .any(|word| said.contains(word))
}

/// What to send of a request its server refused as `error` says, having sent
/// calls while its model reasons where `paired` and their reasoning where
/// `carried`; and whether that holds for the adapter's life once the call is
/// answered. Nothing where neither could be the cause. `strict` says that it
/// asked for calls to be held to their tools' schemas, and `guess` that a server
/// that names nothing may never have heard of it.
///
/// A server renders these through its model's own template, and one that cannot
/// may answer with a failure of its own rather than a refusal.
fn without(
    takes: Takes,
    (paired, carried, strict): (bool, bool, bool),
    guess: bool,
    error: &ProviderError,
) -> Option<(Takes, bool)> {
    let said = error.message.to_lowercase();
    let unheld = Takes {
        strict: false,
        ..takes
    };
    if strict && names_strict(error) {
        return Some((unheld, true));
    }
    let template = error.class == ErrorClass::ProviderInternal
        && ["template", "jinja"].iter().any(|word| said.contains(word));
    if !refused_as_asked(error) && !template {
        return None;
    }
    // One that speaks of the conversation, or of thinking, speaks of what follows.
    let of_these = ["role", "message", "reasoning", "think", "assistant"]
        .iter()
        .any(|word| said.contains(word));
    if guess && strict && !template && !of_these {
        return Some((unheld, true));
    }
    if carried {
        return Some((
            Takes {
                carries: false,
                ..takes
            },
            true,
        ));
    }
    // One that wants the reasoning a call was made with, which this turn has
    // not kept, refuses this call and not every one.
    let wants_reasoning = said.contains("reasoning") && !said.contains("reasoning_effort");
    paired.then_some((
        Takes {
            pairs: false,
            ..takes
        },
        !wants_reasoning,
    ))
}

/// A call's body, rendered, and what it says of the turn's calls.
struct Rendering {
    body: Value,
    /// The rendered tool names, back to the catalogue's.
    names: HashMap<String, String>,
    /// Whether it sends calls as calls while its model reasons.
    paired: bool,
    /// Whether it asks for any call to be held to its tool's schema.
    strict: bool,
    /// The model calls whose reasoning it carries.
    carried: Vec<u32>,
    /// What the call was refused for before it was sent so.
    lost: Lost,
    /// Whether it told its model not to reason.
    none: bool,
}

/// What a call was refused for and then sent without.
#[derive(Debug, Clone, Default)]
struct Lost {
    /// The model calls whose reasoning it was, which the turn lets go of.
    responses: Vec<u32>,
    /// Why, in the server's words.
    why: String,
    /// What its person should know of the deployment for it.
    learned: Option<ServingNote>,
}

/// What the reading of an answer keeps of its reasoning, and what became of the
/// reasoning the call carried.
#[derive(Debug, Clone)]
struct Kept {
    keep: bool,
    carried: usize,
    lost: Lost,
}

impl Kept {
    fn of(rendering: &Rendering, keep: bool) -> Self {
        Self {
            keep,
            carried: rendering.carried.len(),
            lost: rendering.lost.clone(),
        }
    }

    /// What became of what the call carried; nothing where it carried none.
    fn carried(&self) -> Option<ReasoningCarried> {
        let lost = &self.lost.responses;
        (self.carried + lost.len() > 0).then(|| ReasoningCarried {
            sent: self.carried + lost.len(),
            withheld: lost.iter().map(|_| self.lost.why.clone()).collect(),
            let_go: lost.clone(),
        })
    }
}

/// Turn a response into a normalized result or a normalized error.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    names: &HashMap<String, String>,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("x-request-id").map(str::to_owned);
    if !(200..300).contains(&response.status) {
        return Err(error_from(response, request_id));
    }
    let body: Value = serde_json::from_slice(&response.body)
        .map_err(|e| crate::error::not_json(response, request_id.as_deref(), &e))?;
    let usage = usage_of(&body["usage"]);
    normalize_answer(request, &body, names, request_id, usage, Ended::Whole, kept)
        // The answer arrived whole, and its usage, where the server gives one,
        // is the whole.
        .map_err(|error| error.with_usage(usage).reported())
}

/// How an answer's message came to be read whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// A response body read whole: a server that names no finish finished.
    Whole,
    /// A stream that reached `[DONE]`: one that named no finish on the way
    /// may have been cut anywhere, a call's arguments included, so its
    /// finish is `UNKNOWN`, never `TOOL_CALL`.
    Done,
}

/// The server's usage where it reports one, in [`Usage`]'s terms: cached
/// input apart from the rest, which the format counts within its prompt.
/// Where it reports none, nothing is the provider's, and the host's
/// estimate stands.
fn usage_of(usage: &Value) -> Usage {
    let Some(prompt) = usage["prompt_tokens"].as_u64() else {
        return Usage::default();
    };
    let cached = usage["prompt_tokens_details"]["cached_tokens"].as_u64();
    Usage {
        input_tokens: prompt.saturating_sub(cached.unwrap_or(0)),
        output_tokens: usage["completion_tokens"].as_u64().unwrap_or(0),
        reasoning_tokens: None,
        thinking_tokens: usage["completion_tokens_details"]["reasoning_tokens"].as_u64(),
        cached_input_tokens: cached,
        cache_write_tokens: None,
        lasting_cache_write_tokens: None,
        sound_millis: None,
        price_percent: None,
        cost_micros: None,
        provider_reported: true,
        cost_source: None,
    }
}

/// The answer of a successful response, once its usage has been read.
fn normalize_answer(
    request: &InferenceRequest,
    body: &Value,
    names: &HashMap<String, String>,
    request_id: Option<String>,
    usage: Usage,
    ended: Ended,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    let Some(choice) = body["choices"].as_array().and_then(|c| c.first()) else {
        return Err(ProviderError::new(
            ErrorClass::Unknown,
            "the response holds no choice",
        ));
    };
    let message = &choice["message"];
    let text = message["content"].as_str().unwrap_or_default().to_owned();
    let refusal = message["refusal"].as_str().map(bounded);
    let called = message["tool_calls"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();

    // The finish is read before the calls are, so an answer cut off at its
    // output limit says so whatever it called, and one a stream ended without a
    // finish is never taken for a finished call.
    let finish_reason = match (choice["finish_reason"].as_str(), &refusal) {
        (_, Some(_)) => FinishReason::Refusal,
        (Some("length"), None) => FinishReason::Length,
        (Some("content_filter"), None) => FinishReason::ContentFilter,
        (None, None) if ended == Ended::Done => FinishReason::Unknown,
        (Some("stop" | "eos" | "tool_calls" | "function_call") | None, None)
            if !called.is_empty() =>
        {
            FinishReason::ToolCall
        }
        (Some("stop" | "eos") | None, None) => FinishReason::Stop,
        (Some("tool_calls" | "function_call"), None) => FinishReason::ToolCall,
        (Some(_), None) => FinishReason::Unknown,
    };
    // A refusal, or an answer the server's filter stopped, is the whole of its
    // answer.
    let declined = match finish_reason {
        FinishReason::Refusal => Some(refusal.unwrap_or_default()),
        FinishReason::ContentFilter => {
            Some("the server's content filter stopped the answer".to_owned())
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
    let finished = matches!(finish_reason, FinishReason::Stop | FinishReason::ToolCall);

    let mut calls = Vec::new();
    for call in called {
        let rendered = call["function"]["name"].as_str().unwrap_or_default();
        let Some(name) = names.get(rendered) else {
            return Err(ProviderError::new(
                ErrorClass::Unknown,
                format!("the model called {rendered:?}, which was not offered"),
            ));
        };
        let arguments = match &call["function"]["arguments"] {
            // Empty arguments are a finished call's way of calling a tool that
            // takes none, and nothing else's.
            Value::String(text) if finished && text.trim().is_empty() => "{}".to_owned(),
            Value::String(text) => text.clone(),
            // A server that sends the arguments as an object rather than a
            // string of one says the same thing.
            Value::Object(_) => call["function"]["arguments"].to_string(),
            // Absent arguments are never guessed at: the call is malformed,
            // and the loop says so to the model.
            Value::Null => String::new(),
            other => other.to_string(),
        };
        // A field left out may have come as null.
        let arguments = match request.tools.iter().find(|tool| tool.name == *name) {
            Some(tool) => fitting::arguments_given(arguments, &tool.input_schema),
            None => arguments,
        };
        calls.push(ToolCall {
            call_id: call["id"].as_str().unwrap_or_default().to_owned(),
            name: name.clone(),
            arguments,
        });
    }

    // What led to its calls, in the fields its server gave it in, for the
    // turn's next call to give back.
    let reasoning_state = kept
        .keep
        .then(|| reasoning_of(message))
        .flatten()
        .filter(|_| !calls.is_empty())
        .and_then(|reasoning| {
            let tokens = usage
                .thinking_tokens
                .unwrap_or_else(|| (length_of(&reasoning) as u64).div_ceil(3));
            let names = calls
                .iter()
                .filter_map(|call| crate::wire::wire_name(&call.name))
                .collect();
            ReasoningState::new(vec![(0, reasoning)], names, tokens)
        });
    let mut items = Vec::new();
    if request.output_schema.is_some() && finish_reason == FinishReason::Stop {
        // A value that does not parse stays text, and the loop records the
        // missing value (no silent downgrade).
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
        reasoning_carried: kept.carried(),
        reasoning_unkept: None,
        learned: kept.lost.learned,
        unfinished: None,
        allowances: Vec::new(),
        reached: None,
    })
}

/// A tool call as the stream builds it.
#[derive(Debug, Default)]
struct Call {
    /// The `index` its deltas name it by, where they name one.
    index: Option<u64>,
    id: String,
    name: String,
    arguments: String,
}

/// A streamed answer that cannot be read as one answer: two names for one
/// call.
fn malformed(detail: &str) -> ProviderError {
    ProviderError::new(
        ErrorClass::Unknown,
        format!("the server's streamed answer is malformed: {detail}"),
    )
}

/// The format's stream, rebuilt into its message (module docs).
#[derive(Debug)]
struct ChatStream {
    request: InferenceRequest,
    names: HashMap<String, String>,
    request_id: Option<String>,
    id: Option<String>,
    content: String,
    /// Its reasoning, by the field its server streams it in.
    reasoning: serde_json::Map<String, Value>,
    refusal: Option<String>,
    /// The calls, in the order the stream began them.
    calls: Vec<Call>,
    finish_reason: Option<String>,
    usage: Value,
    kept: Kept,
}

impl ChatStream {
    fn answer(&self, ended: Ended) -> Result<InferenceResult, ProviderError> {
        let calls: Vec<Value> = self
            .calls
            .iter()
            .map(|call| {
                json!({
                    "id": call.id,
                    "type": "function",
                    "function": { "name": call.name, "arguments": call.arguments },
                })
            })
            .collect();
        let mut message = json!({ "role": "assistant", "content": self.content });
        for (field, reasoning) in &self.reasoning {
            message[field] = reasoning.clone();
        }
        if let Some(refusal) = &self.refusal {
            message["refusal"] = Value::String(refusal.clone());
        }
        if !calls.is_empty() {
            message["tool_calls"] = Value::Array(calls);
        }
        let body = json!({
            "id": self.id,
            "choices": [{ "index": 0, "message": message, "finish_reason": self.finish_reason }],
            "usage": self.usage,
        });
        let usage = usage_of(&self.usage);
        normalize_answer(
            &self.request,
            &body,
            &self.names,
            self.request_id.clone(),
            usage,
            ended,
            &self.kept,
        )
        // The answer ended as its server ended it, and its usage, where the
        // server gives one, is the whole.
        .map_err(|error| error.with_usage(usage).reported())
    }

    /// The call a delta belongs: by its `index`; without one, by its call's
    /// `id`; without either, the latest call. A call is begun where none is
    /// found, and one whose `id` arrives after its first delta is given it.
    fn call_for(&mut self, delta: &Value) -> &mut Call {
        let index = delta["index"].as_u64();
        let id = delta["id"].as_str().filter(|id| !id.is_empty());
        let found = match (index, id) {
            (Some(index), _) => self.calls.iter().position(|c| c.index == Some(index)),
            (None, Some(id)) => self.calls.iter().position(|c| c.id == id).or_else(|| {
                self.calls
                    .last()
                    .filter(|c| c.id.is_empty() && c.index.is_none())
                    .map(|_| self.calls.len() - 1)
            }),
            (None, None) => self.calls.len().checked_sub(1),
        };
        let at = found.unwrap_or_else(|| {
            self.calls.push(Call {
                index,
                ..Call::default()
            });
            self.calls.len() - 1
        });
        &mut self.calls[at]
    }
}

/// An error a frame with no `choices` says, read by its code where that is one
/// OpenAI's own API gives, or from its status where it gives one: the format's `error`, a bare `message` with an `object` of
/// `error`, a `code` or a `status`, or a `detail`. Nothing for a frame that
/// says no error, a usage alone among them.
fn frame_error(data: &Value) -> Option<ProviderError> {
    let error = if data["error"].is_object() {
        &data["error"]
    } else {
        data
    };
    let said = error["message"]
        .as_str()
        .or_else(|| data["error"].as_str())
        .or_else(|| data["detail"].as_str());
    let status = [&error["code"], &error["status"], &data["status"]]
        .iter()
        .find_map(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|code| code.parse().ok()))
        })
        .and_then(|status| u16::try_from(status).ok());
    let is_error = data["error"].is_object()
        || data["error"].is_string()
        || data["object"] == "error"
        || (said.is_some() && status.is_some_and(|status| status >= 400));
    if !is_error {
        return None;
    }
    let message = bounded(said.unwrap_or_default());
    let overflow = says_overflow(&message);
    let by_status = match status {
        Some(status) if status >= 400 => status_class(status, overflow),
        _ if overflow => ErrorClass::ContextOverflow,
        _ => ErrorClass::ProviderInternal,
    };
    let (class, words) = crate::codes::openai(error).unwrap_or((by_status, ""));
    let mut normalized = ProviderError::new(class, crate::codes::before(words, &message))
        .with_resumes_at(crate::codes::access_resumes(&message));
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message, error)
    {
        normalized = normalized.with_reported_input_tokens(counted);
    }
    Some(normalized)
}

impl crate::sse::Assembler for ChatStream {
    fn usage_so_far(&self) -> Option<Usage> {
        self.usage["prompt_tokens"]
            .is_u64()
            .then(|| usage_of(&self.usage))
    }

    // A call is whole only where the answer finished.
    fn so_far(&self) -> Option<Arrived> {
        Arrived {
            text: self.content.clone(),
            calls: Vec::new(),
        }
        .any()
    }

    fn event(
        &mut self,
        event: crate::sse::SseEvent,
    ) -> Result<crate::sse::Assembled, ProviderError> {
        let mut out = crate::sse::Assembled::default();
        if event.data.trim() == "[DONE]" {
            // An answer that ends here without having named its finish may have
            // been cut anywhere: `UNKNOWN`.
            out.done = Some(self.answer(Ended::Done)?);
            return Ok(out);
        }
        let data: Value = serde_json::from_str(&event.data).map_err(|_| {
            ProviderError::new(ErrorClass::Unknown, "a streamed chunk that is not JSON")
        })?;
        if (data.get("choices").is_none() || data["error"].is_object() || data["error"].is_string())
            && let Some(error) = frame_error(&data)
        {
            return Err(error.with_usage(usage_of(&self.usage)));
        }
        if self.id.is_none() {
            self.id = data["id"].as_str().map(str::to_owned);
        }
        if data["usage"].is_object() {
            self.usage = data["usage"].clone();
            out.events
                .push(StreamEvent::UsageUpdate(usage_of(&self.usage)));
        }
        let Some(choice) = data["choices"].as_array().and_then(|c| c.first()) else {
            return Ok(out);
        };
        let delta = &choice["delta"];
        if let Some(text) = delta["content"].as_str()
            && !text.is_empty()
        {
            self.content.push_str(text);
            out.events.push(StreamEvent::TextDelta {
                text: text.to_owned(),
            });
        }
        // Shown as its server gives it, from the first field that holds any: a
        // server may give the same in two.
        let shown = REASONING_TEXT
            .into_iter()
            .find_map(|field| delta[field].as_str().filter(|piece| !piece.is_empty()))
            .map(str::to_owned)
            .or_else(|| {
                let said: String = delta[REASONING_PARTS]
                    .as_array()?
                    .iter()
                    .filter_map(|part| part["text"].as_str().or_else(|| part["summary"].as_str()))
                    .collect();
                (!said.is_empty()).then_some(said)
            });
        if let Some(text) = shown {
            out.events.push(StreamEvent::ReasoningSummaryDelta { text });
        }
        for field in REASONING_TEXT {
            if let Some(piece) = delta[field].as_str().filter(|piece| !piece.is_empty()) {
                match self.reasoning.get_mut(field) {
                    Some(Value::String(so_far)) => so_far.push_str(piece),
                    _ => {
                        self.reasoning.insert(field.to_owned(), json!(piece));
                    }
                }
            }
        }
        if let Some(pieces) = delta[REASONING_PARTS].as_array() {
            match self.reasoning.get_mut(REASONING_PARTS) {
                Some(Value::Array(so_far)) => so_far.extend(pieces.iter().cloned()),
                _ => {
                    self.reasoning
                        .insert(REASONING_PARTS.to_owned(), Value::Array(pieces.clone()));
                }
            }
        }
        if let Some(refusal) = delta["refusal"].as_str() {
            self.refusal
                .get_or_insert_with(String::new)
                .push_str(refusal);
        }
        for call in delta["tool_calls"].as_array().cloned().unwrap_or_default() {
            let entry = self.call_for(&call);
            if let Some(id) = call["id"].as_str().filter(|id| !id.is_empty()) {
                if entry.id.is_empty() {
                    id.clone_into(&mut entry.id);
                } else if entry.id != id {
                    return Err(malformed("one call was given two ids"));
                }
            }
            // A name is set once; a repeat of it is ignored, and another is
            // two answers in one.
            if let Some(name) = call["function"]["name"].as_str().filter(|n| !n.is_empty()) {
                if entry.name.is_empty() {
                    name.clone_into(&mut entry.name);
                } else if entry.name != name {
                    return Err(malformed("one call was given two names"));
                }
            }
            if let Some(piece) = call["function"]["arguments"].as_str() {
                entry.arguments.push_str(piece);
                out.events.push(StreamEvent::ToolCallDelta {
                    call_id: entry.id.clone(),
                    arguments: piece.to_owned(),
                });
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish_reason = Some(reason.to_owned());
            // A call is complete only where the answer finished; one cut off
            // is the answer's to say, at its end.
            let complete = !matches!(reason, "length" | "content_filter");
            for call in self.calls.iter().filter(|_| complete) {
                if let Some(name) = self.names.get(&call.name) {
                    out.events.push(StreamEvent::ToolCallCompleted(ToolCall {
                        call_id: call.id.clone(),
                        name: name.clone(),
                        arguments: call.arguments.clone(),
                    }));
                }
            }
        }
        Ok(out)
    }

    fn ended(self) -> Result<InferenceResult, ProviderError> {
        if self.finish_reason.is_some() {
            return self.answer(Ended::Done);
        }
        Err(crate::sse::cut_short().with_usage(usage_of(&self.usage)))
    }
}

/// Whether `message` says the prompt did not fit the model's window. The
/// format has no code for it, so each server's words are read, as the
/// adapter classifies the failure: vLLM's and the format's own `maximum
/// context length`, llama.cpp's `context size`, TGI's `inputs` tokens plus
/// `max_new_tokens` past the bound, LM Studio's model loaded with too short
/// a context, and the like. Read after [`crate::error::class_by_words`], so an
/// out-of-memory is never one.
fn says_overflow(message: &str) -> bool {
    let message = message.to_lowercase();
    [
        "maximum context length",
        "context length exceeded",
        "context size",
        "context window",
        "too many tokens",
        "`inputs` tokens + `max_new_tokens` must be <=",
        "inputs tokens + max_new_tokens must be <=",
        "context the overflows",
        "context length of only",
    ]
    .iter()
    .any(|phrase| message.contains(phrase))
}

/// The prompt's tokens as an overflow's message counts them, where it does:
/// `you requested N tokens`, `resulted in N tokens`, or llama.cpp's
/// `n_prompt_tokens`.
fn counted_prompt(message: &str, error: &Value) -> Option<u64> {
    if let Some(count) = error["n_prompt_tokens"].as_u64() {
        return Some(count);
    }
    ["resulted in", "you requested"].iter().find_map(|marker| {
        let (_, after) = message.split_once(marker)?;
        let digits: String = after
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    })
}

/// The class of a failure with HTTP `status`, `overflow` saying whether its
/// words name the window.
const fn status_class(status: u16, overflow: bool) -> ErrorClass {
    match status {
        // TGI answers its validation errors, an overflow among them, `422`.
        400 | 413 | 422 if overflow => ErrorClass::ContextOverflow,
        401 => ErrorClass::Authentication,
        402 => ErrorClass::Billing,
        403 => ErrorClass::Authorization,
        // A model or an endpoint the server does not have is the deployment's,
        // a local server's that has not loaded it among them.
        404 => ErrorClass::NotFound,
        408 | 504 => ErrorClass::Timeout,
        429 => ErrorClass::RateLimit,
        502 | 503 => ErrorClass::Overloaded,
        500..=599 => ErrorClass::ProviderInternal,
        // Every other 4xx is the request's, a 405 or a 415 from a server that
        // will not take it as any other does.
        400..=499 => ErrorClass::InvalidRequest,
        _ => ErrorClass::Unknown,
    }
}

/// An unsuccessful response, normalized. Servers differ in where they put the
/// message: the format's `error.message`, a bare `message`, or a `detail`.
/// An error status, which the server does not bill.
pub(crate) fn error_from(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    error_said(response, request_id).reported()
}

/// [`error_from`]'s error, its billing not yet marked.
fn error_said(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let error = if body["error"].is_object() {
        &body["error"]
    } else {
        &body
    };
    let mut message = bounded(
        error["message"]
            .as_str()
            .or_else(|| body["detail"].as_str())
            .or_else(|| body["error"].as_str())
            .unwrap_or_default(),
    );
    let code = error["code"]
        .as_str()
        .or_else(|| error["type"].as_str())
        .unwrap_or_default()
        .to_owned();
    // A code OpenAI's own API gives, which a gateway to it passes on, names one
    // cause; then out of memory and an output cap are read in the words before
    // an overflow is, and before the status says anything.
    let known = crate::codes::known(response.status, crate::codes::openai(error), &message);
    if let Some((_, said)) = known {
        message = crate::codes::before(said, &message);
    }
    // A `401` with no error of the server's was likelier refused on the way
    // than by the server.
    if response.status == 401 && message.is_empty() && code.is_empty() {
        message = crate::error::REFUSED_WITHOUT_ANSWER.to_owned();
    }
    let overflow =
        says_overflow(&message) || code.contains("context") || code == "exceed_context_size_error";
    let class = known.map_or_else(
        || status_class(response.status, overflow),
        |(class, _)| class,
    );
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
    if !code.is_empty() {
        normalized = normalized.with_provider_code(code);
    }
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message, error)
    {
        normalized = normalized.with_reported_input_tokens(counted);
    }
    crate::codes::Hints::of(response)
        .on(normalized.with_resumes_at(crate::codes::access_resumes(&message)))
}

#[async_trait]
impl ProviderAdapter for CompatibleAdapter {
    fn name(&self) -> &str {
        "openai_compatible"
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::OpenaiCompatible
    }

    fn files_taken(&self) -> crate::files::FilesTaken {
        let taken = crate::files::FilesTaken {
            pdf: Some(crate::files::Most {
                kinds: crate::files::PDF,
                bytes: oath_core::image::MAX_CALL_IMAGE_BYTES,
                pages: 100,
                millis: 0,
                tokens: oath_core::image::ESTIMATED_IMAGE_TOKENS,
            }),
            ..crate::files::FilesTaken::default()
        };
        self.files
            .within(taken.of(&self.deployment.constraints.supported_modalities))
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        let rendering = self.render_with(request, Images::Measured, self.takes())?;
        Ok(measured(
            request,
            &rendering.body,
            |text| self.estimate_text_tokens(text),
            |attachment| self.estimate_attachment_tokens(attachment),
        ))
    }

    /// **Provisional.** Whatever the server's tokenizer is, it is not known
    /// here; one token per three bytes overestimates ordinary prose and code,
    /// the safe direction, and an overflow's count corrects it.
    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.len() as u64).div_ceil(3)
    }

    fn natively_represents(&self, schema: &Value) -> bool {
        // What a server's constrained decoding accepts varies; the rules of
        // OpenAI's own strict mode are the ones a server speaking its format
        // most surely holds to.
        self.deployment.constraints.supports_structured_output
            && !self.refused.holds(schema)
            && fitting::fitted(schema, &fitting::OPENAI).is_some()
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

impl CompatibleAdapter {
    /// Open `rendering`, `request`'s body, as a stream.
    async fn open(
        &self,
        request: InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceStream, ProviderError> {
        let kept = Kept::of(&rendering, self.keeps(&request));
        let Rendering {
            mut body, names, ..
        } = rendering;
        body["stream"] = Value::Bool(true);
        body["stream_options"] = json!({ "include_usage": true });
        let headers = self.headers()?;
        let body = serde_json::to_vec(&body).map_err(|e| {
            ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
        })?;
        let mut response = self
            .transport
            .post_streaming(
                &self.deployment.endpoint,
                headers,
                body,
                self.deployment.timeout,
                reach(self.deployment.reach, &request),
            )
            .await
            .map_err(transport_error)?;
        let reached = response.peer.map(|peer| crate::http::place_of(peer.ip()));
        let request_id = response.header("x-request-id").map(str::to_owned);
        if !(200..300).contains(&response.status) {
            // An error status, which no server bills, though its body is
            // lost.
            let whole = response
                .collect()
                .await
                .map_err(|e| transport_error(e).reported())?;
            return Err(error_from(&whole, request_id).with_reached(reached));
        }
        if !crate::sse::is_event_stream(&mut response).await {
            let whole = response.collect().await.map_err(transport_error)?;
            return reached_through(&whole, normalize(&request, &whole, &names, &kept))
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
            ChatStream {
                request,
                names,
                request_id,
                id: None,
                content: String::new(),
                reasoning: serde_json::Map::new(),
                refusal: None,
                calls: Vec::new(),
                finish_reason: None,
                usage: Value::Null,
                kept,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_is_the_servers_only_where_it_reports_one() {
        let reported = usage_of(&json!({
            "prompt_tokens": 50,
            "completion_tokens": 7,
            "prompt_tokens_details": { "cached_tokens": 20 }
        }));
        assert_eq!(reported.input_tokens, 30);
        assert_eq!(reported.cached_input_tokens, Some(20));
        assert!(reported.provider_reported);
        let silent = usage_of(&Value::Null);
        assert!(!silent.provider_reported, "none reported is none assumed");
    }

    #[test]
    fn an_overflow_is_read_from_each_servers_words_with_its_count() {
        assert!(says_overflow(
            "This model's maximum context length is 4096 tokens. However, you requested 5000 \
             tokens (4900 in the messages, 100 in the completion)."
        ));
        assert!(says_overflow(
            "the request exceeds the available context size, try increasing it"
        ));
        assert!(!says_overflow("model not found"));
        assert_eq!(
            counted_prompt(
                "However, you requested 5000 tokens (4900 in the messages)",
                &Value::Null
            ),
            Some(5000)
        );
        assert_eq!(
            counted_prompt(
                "the request exceeds the available context size",
                &json!({ "n_prompt_tokens": 9000 })
            ),
            Some(9000)
        );
    }
}
