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
//! the server between calls.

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
use crate::wire::{Rendered, bounded, reach, reached_through, split, tool_names, transport_error};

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
    inflight: Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>,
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
            inflight: Mutex::new(HashMap::new()),
        }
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
        let Rendered { system, user } = split(request)?;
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

        let mut messages = Vec::new();
        if !system.is_empty() {
            messages.push(json!({ "role": "system", "content": system.join("\n\n") }));
        }
        messages.push(json!({ "role": "user", "content": user }));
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
        let secret = binding
            .resolve(self.resolver.as_ref())
            .map_err(|e| ProviderError::new(ErrorClass::Authentication, e.to_string()))?;
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", secret.expose_to_send()))
            .map_err(|_| {
                ProviderError::new(
                    ErrorClass::Authentication,
                    format!(
                        "credential binding {} holds material that is not a valid header value",
                        binding.name
                    ),
                )
            })?;
        bearer.set_sensitive(true);
        headers.push((http::header::AUTHORIZATION, bearer));
        Ok(headers)
    }

    async fn send(&self, request: &InferenceRequest) -> Result<InferenceResult, ProviderError> {
        let (body, names) = self.render(request)?;
        // Resolved after rendering, so a request this deployment cannot carry
        // never reads the credential at all.
        let headers = self.headers()?;
        let body = serde_json::to_vec(&body)
            .map_err(|e| ProviderError::new(ErrorClass::InvalidRequest, e.to_string()))?;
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
    let body: Value = serde_json::from_slice(&response.body).map_err(|e| {
        ProviderError::new(
            ErrorClass::Unknown,
            format!("the response is not JSON: {e}"),
        )
    })?;
    let usage = usage_of(&body["usage"]);
    normalize_answer(request, &body, names, schema_requested, request_id, usage)
        .map_err(|error| error.with_usage(usage))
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
    let mut calls = Vec::new();
    for call in message["tool_calls"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let rendered = call["function"]["name"].as_str().unwrap_or_default();
        let Some(name) = names.get(rendered) else {
            return Err(ProviderError::new(
                ErrorClass::Unknown,
                format!("the model called {rendered:?}, which was not offered"),
            ));
        };
        let arguments = match &call["function"]["arguments"] {
            Value::String(text) => text.clone(),
            // A server that sends the arguments as an object rather than a
            // string of one says the same thing.
            Value::Object(_) => call["function"]["arguments"].to_string(),
            _ => "{}".to_owned(),
        };
        calls.push(ToolCall {
            call_id: call["id"].as_str().unwrap_or_default().to_owned(),
            name: name.clone(),
            arguments,
        });
    }

    let finish_reason = match (choice["finish_reason"].as_str(), &refusal) {
        (_, Some(_)) => FinishReason::Refusal,
        (_, None) if !calls.is_empty() => FinishReason::ToolCall,
        (Some("stop" | "eos") | None, None) => FinishReason::Stop,
        (Some("length"), None) => FinishReason::Length,
        (Some("tool_calls" | "function_call"), None) => FinishReason::ToolCall,
        (Some("content_filter"), None) => FinishReason::ContentFilter,
        (Some(_), None) => FinishReason::Unknown,
    };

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
        reached: None,
    })
}

/// Whether `message` says the prompt did not fit the model's window. The
/// format has no code for it, so each server's words are read, as the
/// adapter classifies the failure: vLLM's and the format's own `maximum
/// context length`, llama.cpp's `context size`, and the like.
fn says_overflow(message: &str) -> bool {
    let message = message.to_lowercase();
    [
        "maximum context length",
        "context length exceeded",
        "context size",
        "context window",
        "too many tokens",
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

/// An unsuccessful response, normalized. Servers differ in where they put the
/// message: the format's `error.message`, a bare `message`, or a `detail`.
fn error_from(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let error = if body["error"].is_object() {
        &body["error"]
    } else {
        &body
    };
    let message = bounded(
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
    let overflow =
        says_overflow(&message) || code.contains("context") || code == "exceed_context_size_error";
    let class = match response.status {
        400 | 413 if overflow => ErrorClass::ContextOverflow,
        401 => ErrorClass::Authentication,
        403 => ErrorClass::Authorization,
        408 | 504 => ErrorClass::Timeout,
        429 => ErrorClass::RateLimit,
        502 | 503 => ErrorClass::Overloaded,
        500..=599 => ErrorClass::ProviderInternal,
        // Every other 4xx is the request's, a 405 or a 415 from a server that
        // will not take it as any other does.
        400..=499 => ErrorClass::InvalidRequest,
        _ => ErrorClass::Unknown,
    };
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
        let (body, _) = self.render(request)?;
        Ok(self.estimate_text_tokens(&body.to_string()))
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
        // The completed answer, delivered as events.
        let result = self.invoke(request).await?;
        let mut events: Vec<Result<StreamEvent, ProviderError>> = Vec::new();
        for item in &result.items {
            match item {
                InferenceOutputItem::AssistantText { text } => {
                    events.push(Ok(StreamEvent::TextDelta { text: text.clone() }));
                }
                InferenceOutputItem::ToolCall(call) => {
                    events.push(Ok(StreamEvent::ToolCallCompleted(call.clone())));
                }
                _ => {}
            }
        }
        events.push(Ok(StreamEvent::UsageUpdate(result.usage)));
        events.push(Ok(StreamEvent::Completed(Box::new(result))));
        Ok(Box::pin(futures_util::stream::iter(events)))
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
