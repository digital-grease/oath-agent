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
//! `system` message, everything else as one `user` message. Nothing is kept at
//! the server between calls. An image `artifact.view` shows the model makes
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
use oath_core::inference::{FinishReason, ModelConstraints, ReasoningIntensity, Usage};
use serde_json::{Value, json};

use crate::contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ProviderAdapter,
    StreamEvent, ToolCall,
};
use crate::credential::{CredentialBinding, CredentialResolver};
use crate::error::{ErrorClass, ProviderError};
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::wire::{
    Images, Pairing, Part, Rendered, answers, bounded, measured, reach, reached_through, split,
    tool_names, transport_error,
};

/// How long one call may take, when the deployment names no limit.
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
        self.render_with(request, Images::Sent(&prepared))
    }

    /// What a call's images are scaled to: the native edge its model
    /// declares alone, this API documenting no bound on many images.
    fn image_target(&self) -> crate::scale::Target {
        crate::scale::target_for(&self.deployment.constraints, None)
    }

    /// As [`Self::render`], its images written as their call prepared them
    /// or, to be measured, left empty. A request it cannot render is never
    /// sent.
    fn render_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
    ) -> Result<(Value, HashMap<String, String>), ProviderError> {
        self.rendered_with(request, images)
            .map_err(ProviderError::not_sent)
    }

    /// [`Self::render_with`]'s rendering, its failures not yet marked.
    fn rendered_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
    ) -> Result<(Value, HashMap<String, String>), ProviderError> {
        // A turn's calls go as the wire's own `tool_calls` and `tool`
        // messages where the request asks for no reasoning: a server that
        // reasons may want the reasoning the model wrote sent back with the
        // calls it made, which the host does not keep, so with a reasoning
        // level each result is headed by its call in the user message instead.
        let pairing = if request.reasoning == ReasoningIntensity::Off {
            Pairing::Native
        } else {
            Pairing::Text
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
                        Part::Image { media_type, data } => json!({
                            "type": "image_url",
                            "image_url": { "url": format!("data:{media_type};base64,{data}") },
                        }),
                    })
                    .collect(),
            ),
        };
        let Rendered { system, pairs, .. } = rendered;
        let mut messages = Vec::new();
        if !system.is_empty() {
            messages.push(json!({ "role": "system", "content": system.join("\n\n") }));
        }
        messages.push(json!({ "role": "user", "content": content }));
        // Each answer's calls as an assistant message of its `tool_calls`,
        // then a `tool` message for what each returned.
        for answer in answers(&pairs) {
            let calls: Vec<Value> = answer
                .iter()
                .map(|pair| {
                    json!({
                        "id": pair.call_id,
                        "type": "function",
                        "function": { "name": pair.name, "arguments": pair.arguments },
                    })
                })
                .collect();
            // An empty content rather than none: some servers require the
            // key, and every one takes it empty beside `tool_calls`.
            messages.push(json!({ "role": "assistant", "content": "", "tool_calls": calls }));
            let mut shown: Vec<Value> = Vec::new();
            for pair in answer {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": pair.call_id,
                    "content": pair.output,
                }));
                if !pair.images.is_empty() {
                    shown.push(json!({
                        "type": "text",
                        "text": format!("The image call {} returned:", pair.call_id),
                    }));
                }
                shown.extend(pair.images.iter().filter_map(|image| match image {
                    Part::Image { media_type, data } => Some(json!({
                        "type": "image_url",
                        "image_url": { "url": format!("data:{media_type};base64,{data}") },
                    })),
                    Part::Text(_) => None,
                }));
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
        if !tools.is_empty() {
            body["tools"] = Value::Array(
                tools
                    .into_iter()
                    .map(|(rendered, tool)| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": rendered,
                                "description": tool.description,
                                "parameters": tool.input_schema,
                            }
                        })
                    })
                    .collect(),
            );
        }
        // A level is sent only where the deployment declares its server takes
        // one, which declaring a level beyond `OFF` says.
        let effort = match request.reasoning {
            ReasoningIntensity::Off => None,
            ReasoningIntensity::Minimal => Some("minimal"),
            ReasoningIntensity::Low => Some("low"),
            ReasoningIntensity::Medium => Some("medium"),
            ReasoningIntensity::High => Some("high"),
            other => {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    format!("reasoning level {other:?} has no mapping for this wire format"),
                ));
            }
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
            if !self.natively_represents(schema) {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "this deployment does not declare structured output for this schema",
                ));
            }
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": { "name": "result", "schema": schema, "strict": true },
            });
        }
        Ok((body, names))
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

    async fn send(&self, request: &InferenceRequest) -> Result<InferenceResult, ProviderError> {
        let prepared = crate::scale::prepare_off_executor(request, self.image_target()).await?;
        let (body, names) = self.render_with(request, Images::Sent(&prepared))?;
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
        reached_through(
            &response,
            normalize(request, &response, &names, request.output_schema.is_some()),
        )
    }
}

/// Turn a response into a normalized result or a normalized error.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    names: &HashMap<String, String>,
    schema_requested: bool,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("x-request-id").map(str::to_owned);
    if !(200..300).contains(&response.status) {
        return Err(error_from(response, request_id));
    }
    let body: Value = serde_json::from_slice(&response.body)
        .map_err(|e| crate::error::not_json(response, request_id.as_deref(), &e))?;
    let usage = usage_of(&body["usage"]);
    normalize_answer(
        request,
        &body,
        names,
        schema_requested,
        request_id,
        usage,
        Ended::Whole,
    )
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
        cached_input_tokens: cached,
        cache_write_tokens: None,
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
    schema_requested: bool,
    request_id: Option<String>,
    usage: Usage,
    ended: Ended,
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
        calls.push(ToolCall {
            call_id: call["id"].as_str().unwrap_or_default().to_owned(),
            name: name.clone(),
            arguments,
        });
    }

    let mut items = Vec::new();
    if schema_requested && finish_reason == FinishReason::Stop {
        // A value that does not parse stays text, and the loop records the
        // missing value (no silent downgrade).
        match serde_json::from_str::<Value>(text.trim()) {
            Ok(value) => items.push(InferenceOutputItem::StructuredOutput { value }),
            Err(_) => items.push(InferenceOutputItem::AssistantText { text }),
        }
    } else if !text.is_empty() {
        items.push(InferenceOutputItem::AssistantText { text });
    }
    items.extend(calls.into_iter().map(InferenceOutputItem::ToolCall));
    match finish_reason {
        FinishReason::Refusal => items.push(InferenceOutputItem::Refusal {
            message: refusal.unwrap_or_default(),
        }),
        FinishReason::ContentFilter => items.push(InferenceOutputItem::Refusal {
            message: "the server's content filter stopped the answer".to_owned(),
        }),
        _ => {}
    }

    Ok(InferenceResult {
        invocation_id: request.invocation_id,
        items,
        finish_reason,
        usage,
        provider_request_id: request_id,
        provider_response_id: body["id"].as_str().map(str::to_owned),
        provider_state: None,
        reasoning_state: None,
        reasoning_carried: None,
        reasoning_unkept: None,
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
    schema_requested: bool,
    request_id: Option<String>,
    id: Option<String>,
    content: String,
    refusal: Option<String>,
    /// The calls, in the order the stream began them.
    calls: Vec<Call>,
    finish_reason: Option<String>,
    usage: Value,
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
            self.schema_requested,
            self.request_id.clone(),
            usage,
            ended,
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

/// An error a frame with no `choices` says, read from its status where it
/// gives one: the format's `error`, a bare `message` with an `object` of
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
    let class = match status {
        Some(status) if status >= 400 => status_class(status, overflow),
        _ if overflow => ErrorClass::ContextOverflow,
        _ => ErrorClass::ProviderInternal,
    };
    let mut normalized = ProviderError::new(class, message.clone());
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
        // An account that cannot pay is refused as one without permission, as
        // the Messages API's is.
        402 | 403 => ErrorClass::Authorization,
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
fn error_from(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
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
    // Out of memory and an output cap are read in the words before an overflow
    // is, and before the status says anything.
    let by_words = crate::error::class_by_words(response.status, &message);
    if let Some((_, said)) = by_words {
        message = format!("{said}: {message}");
    }
    // A `401` with no error of the server's was likelier refused on the way
    // than by the server.
    if response.status == 401 && message.is_empty() && code.is_empty() {
        message = crate::error::REFUSED_WITHOUT_ANSWER.to_owned();
    }
    let overflow =
        says_overflow(&message) || code.contains("context") || code == "exceed_context_size_error";
    let class = by_words.map_or_else(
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
    if let Some(seconds) = response
        .header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        normalized = normalized.with_retry_after_ms(seconds.saturating_mul(1_000));
    }
    normalized
}

#[async_trait]
impl ProviderAdapter for CompatibleAdapter {
    fn name(&self) -> &str {
        "openai_compatible"
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::OpenaiCompatible
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        let (body, _) = self.render_with(request, Images::Measured)?;
        Ok(measured(
            request,
            &body,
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
        // What a server's constrained decoding accepts varies; the narrow
        // rules of strict mode are the ones a server speaking this format
        // most surely holds to.
        self.deployment.constraints.supports_structured_output
            && crate::openai::constrainable(schema)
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
        let prepared = crate::scale::prepare_off_executor(&request, self.image_target()).await?;
        let (mut body, names) = self.render_with(&request, Images::Sent(&prepared))?;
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
            let schema_requested = request.output_schema.is_some();
            return reached_through(
                &whole,
                normalize(&request, &whole, &names, schema_requested),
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
            ChatStream {
                request,
                names,
                schema_requested,
                request_id,
                id: None,
                content: String::new(),
                refusal: None,
                calls: Vec::new(),
                finish_reason: None,
                usage: Value::Null,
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
