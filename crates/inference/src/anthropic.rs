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
//! The context is recompiled for every invocation, so a prior tool
//! call's result arrives as a `TOOL_OBSERVATION` fragment rather than as a
//! paired `tool_result` block, and no provider conversation state is kept.
//!
//! # What is not here yet
//!
//! Wire streaming: [`ProviderAdapter::stream`] delivers the completed answer as
//! events, which permits. Prompt-cache metadata. Images and documents: the
//! deployment advertises text only, so routing never sends one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use oath_core::context::SemanticRole;
use oath_core::ids::InvocationId;
use oath_core::inference::{FinishReason, ModelConstraints, ReasoningIntensity, Usage};
use serde_json::{Value, json};

use crate::contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ProviderAdapter,
    StreamEvent, ToolCall,
};
use crate::credential::{CredentialBinding, CredentialResolver};
use crate::error::{ErrorClass, ProviderError};
use crate::http::{HttpResponse, HttpTransport, TransportError};

/// The Messages API endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://api.anthropic.com/v1/messages";

/// The API version every request declares.
pub const API_VERSION: &str = "2023-06-01";

/// How long one call may take, when the deployment names no limit.
///
/// **Provisional.** A long answer at a high effort level can take minutes; ten
/// bounds a hung connection without cutting off an ordinary one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// How much of a provider's error message is kept.
///
/// **Provisional.** Enough for the provider's explanation; an error body is
/// not a channel for arbitrary text into the ledger.
const MAX_ERROR_MESSAGE_BYTES: usize = 512;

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
/// through a log line about the adapter (invariant 5).
pub struct AnthropicAdapter {
    deployment: AnthropicDeployment,
    resolver: Arc<dyn CredentialResolver>,
    transport: Arc<dyn HttpTransport>,
    inflight: Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>,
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
        Self {
            deployment,
            resolver,
            transport,
            inflight: Mutex::new(HashMap::new()),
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
        let mut system: Vec<&str> = Vec::new();
        let mut user = String::new();
        for message in &request.context.messages {
            if !message.attachments.is_empty() {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "this deployment carries text only, and a context message has attachments",
                ));
            }
            match message.role {
                SemanticRole::SystemPolicy | SemanticRole::AgentContract => {
                    system.push(&message.content);
                }
                role => {
                    let label = role_label(role);
                    if !user.is_empty() {
                        user.push_str("\n\n");
                    }
                    user.push_str(&format!("<{label}>\n{}\n</{label}>", message.content));
                }
            }
        }
        if user.is_empty() {
            return Err(ProviderError::new(
                ErrorClass::InvalidRequest,
                "the compiled context has no content for the user turn",
            ));
        }

        let (tools, names) = render_tools(request)?;
        let constraints = &self.deployment.constraints;
        let max_tokens = request
            .max_output_tokens
            .unwrap_or(constraints.output_limit)
            .min(constraints.output_limit);

        let mut body = json!({
            "model": self.deployment.model,
            "max_tokens": max_tokens,
            "messages": [{ "role": "user", "content": [{ "type": "text", "text": user }] }],
        });
        if !system.is_empty() {
            body["system"] = Value::String(system.join("\n\n"));
        }
        if !tools.is_empty() {
            body["tools"] = Value::Array(tools);
        }

        let mut output_config = serde_json::Map::new();
        match request.reasoning {
            // A provider-native control, never an instruction.
            ReasoningIntensity::Off => {
                body["thinking"] = json!({ "type": "disabled" });
            }
            ReasoningIntensity::Low => {
                output_config.insert("effort".into(), json!("low"));
            }
            ReasoningIntensity::Medium => {
                output_config.insert("effort".into(), json!("medium"));
            }
            ReasoningIntensity::High => {
                output_config.insert("effort".into(), json!("high"));
            }
            other => {
                // An unsupported level is not silently mapped to a nearby one.
                // The deployment should not have advertised it.
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    format!("reasoning level {other:?} has no mapping for this provider"),
                ));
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
        Ok((body, names))
    }

    fn headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, ProviderError> {
        let secret = self
            .deployment
            .binding
            .resolve(self.resolver.as_ref())
            .map_err(|e| ProviderError::new(ErrorClass::Authentication, e.to_string()))?;
        let mut key = HeaderValue::from_str(secret.expose_to_send()).map_err(|_| {
            ProviderError::new(
                ErrorClass::Authentication,
                format!(
                    "credential binding {} holds material that is not a valid header value",
                    self.deployment.binding.name
                ),
            )
        })?;
        // Kept out of any debug rendering of the request, and out of HPACK's
        // dynamic table on HTTP/2.
        key.set_sensitive(true);
        Ok(vec![
            (HeaderName::from_static("x-api-key"), key),
            (
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(API_VERSION),
            ),
            (
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ])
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
            )
            .await
            .map_err(transport_error)?;
        normalize(request, &response, &names, request.output_schema.is_some())
    }
}

/// The element name a semantic role is wrapped in.
fn role_label(role: SemanticRole) -> &'static str {
    match role {
        SemanticRole::SystemPolicy => "system_policy",
        SemanticRole::AgentContract => "agent_contract",
        SemanticRole::CurrentUser => "current_user",
        SemanticRole::ProjectInstruction => "project_instruction",
        SemanticRole::TaskState => "task_state",
        SemanticRole::Skill => "skill",
        SemanticRole::MemoryEvidence => "memory_evidence",
        SemanticRole::ToolObservation => "tool_observation",
        SemanticRole::Transcript => "transcript",
        SemanticRole::AgentResult => "agent_result",
        SemanticRole::WorkingMemory => "working_memory",
        // A third party's words, labelled as what they are.
        SemanticRole::ExtensionCatalog => "extension_catalog",
        // A role added after this renderer still reaches the user message and
        // never the system content, which only the two roles above can.
        _ => "context",
    }
}

/// The provider's tool definitions, and the map back to catalogue names.
///
/// The API's tool names allow letters, digits, `_` and `-`; the catalogue's
/// use dots (`inspect.file`). Each dot becomes `_`, and two catalogue names
/// that would render alike are refused rather than one shadowing the other.
fn render_tools(
    request: &InferenceRequest,
) -> Result<(Vec<Value>, HashMap<String, String>), ProviderError> {
    let mut tools = Vec::new();
    let mut names = HashMap::new();
    for tool in &request.tools {
        let rendered: String = tool
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if rendered.is_empty() || rendered.len() > 64 {
            return Err(ProviderError::new(
                ErrorClass::InvalidToolSchema,
                format!(
                    "tool name {:?} cannot be rendered for this provider",
                    tool.name
                ),
            ));
        }
        if let Some(previous) = names.insert(rendered.clone(), tool.name.clone()) {
            return Err(ProviderError::new(
                ErrorClass::InvalidToolSchema,
                format!(
                    "tools {previous:?} and {:?} both render as {rendered:?}",
                    tool.name
                ),
            ));
        }
        tools.push(json!({
            "name": rendered,
            "description": tool.description,
            "input_schema": tool.input_schema,
        }));
    }
    Ok((tools, names))
}

/// Whether `schema` uses only what the provider can constrain output to.
///
/// From the provider's documentation: no recursion or `$ref`, no numeric or
/// string-length bounds, and every object closed with `additionalProperties:
/// false`. A schema outside that is not refused; it is routed as one this
/// deployment cannot natively represent.
fn constrainable(schema: &Value) -> bool {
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

fn bounded(text: &str) -> String {
    if text.len() <= MAX_ERROR_MESSAGE_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_ERROR_MESSAGE_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn transport_error(error: TransportError) -> ProviderError {
    let class = match &error {
        TransportError::Refused(_) => ErrorClass::InvalidRequest,
        TransportError::Connect(_) | TransportError::Read(_) => ErrorClass::Network,
        TransportError::Timeout(_) => ErrorClass::Timeout,
    };
    ProviderError::new(class, error.to_string())
}

/// Turn a response into a normalized result or a normalized error.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    names: &HashMap<String, String>,
    schema_requested: bool,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("request-id").map(str::to_owned);
    if response.status != 200 {
        return Err(error_from(response, request_id));
    }
    let body: Value = serde_json::from_slice(&response.body).map_err(|e| {
        ProviderError::new(
            ErrorClass::Unknown,
            format!("the response is not JSON: {e}"),
        )
    })?;

    // Read first: a 200 response this adapter refuses was still billed, and
    // the refusal carries what it cost.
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
    normalize_answer(request, &body, names, schema_requested, request_id, usage)
        .map_err(|error| error.with_usage(usage))
}

/// The answer of a 200 response, once its usage has been read.
fn normalize_answer(
    request: &InferenceRequest,
    body: &Value,
    names: &HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    usage: Usage,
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
    for block in body["content"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        match block["type"].as_str().unwrap_or_default() {
            "text" => texts.push(block["text"].as_str().unwrap_or_default().to_owned()),
            "tool_use" => {
                let rendered = block["name"].as_str().unwrap_or_default();
                let Some(name) = names.get(rendered) else {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!("the model called {rendered:?}, which was not offered"),
                    ));
                };
                calls.push(ToolCall {
                    call_id: block["id"].as_str().unwrap_or_default().to_owned(),
                    name: name.clone(),
                    arguments: block["input"].to_string(),
                });
            }
            // Private reasoning is not persisted; it never becomes an output
            // item.
            "thinking" | "redacted_thinking" => {}
            other => {
                return Err(ProviderError::new(
                    ErrorClass::Unknown,
                    format!("unexpected content block {other:?}"),
                ));
            }
        }
    }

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
    })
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

/// A non-200 response, normalized.
fn error_from(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let kind = body["error"]["type"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let message = bounded(body["error"]["message"].as_str().unwrap_or_default());
    let class = match (response.status, kind.as_str()) {
        // An oversized prompt is reported as an ordinary invalid request; the
        // message is the only thing that says it was the window, and the loop
        // needs to know.
        (400, _)
            if message.contains("prompt is too long")
                || message.contains("exceed context limit") =>
        {
            ErrorClass::ContextOverflow
        }
        (400, _) => ErrorClass::InvalidRequest,
        (401, _) => ErrorClass::Authentication,
        (402 | 403, _) => ErrorClass::Authorization,
        (404 | 413, _) => ErrorClass::InvalidRequest,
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
    error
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
        let (body, _) = self.render(request)?;
        Ok(self.estimate_text_tokens(&body.to_string()))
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
        // The completed answer, delivered as events: permits it, because deltas
        // are transient and the completion is durable.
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

    #[test]
    fn every_semantic_role_has_its_own_element_name() {
        use SemanticRole as R;
        let all = [
            R::SystemPolicy,
            R::AgentContract,
            R::CurrentUser,
            R::ProjectInstruction,
            R::TaskState,
            R::Skill,
            R::MemoryEvidence,
            R::ToolObservation,
            R::Transcript,
            R::AgentResult,
        ];
        let labels: std::collections::BTreeSet<_> = all.iter().map(|r| role_label(*r)).collect();
        assert_eq!(labels.len(), all.len());
    }
}
