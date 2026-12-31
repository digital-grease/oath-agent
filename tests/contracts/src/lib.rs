//! The provider contract suite's harness.
//!
//! The suite's checks are [`oath_inference::probe`]'s, so that `oath model
//! probe` runs the same ones; what lives here is what runs them against
//! every adapter with no network: a loopback server for each wire format
//! the live adapters speak, answering as a deployment that can do what the
//! suite asks or as one that cannot, and each adapter built against it.
//!
//! A server's reply is chosen from the request it receives, as a real
//! deployment's is: a schema asked for is met, a tool asked to be called is
//! called, a tool's result is answered from. So a check passes against it
//! only if the adapter sent what the check asked, in its wire format's terms,
//! and read the answer back as the contract says.
//!
//! A server may also write a wire format's raw answer piece by piece with its
//! pauses, then close or go quiet ([`Server::start_frames`]), for an answer cut
//! off, a partial call and a stalled stream, each adapter held to bounds of a
//! fraction of a second ([`bounded`]); and a Chat Completions server may keep only
//! the end of a long prompt, reporting the count it kept
//! ([`Server::start_window`]), for a silent overflow and the window probe.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::ids::CredentialBindingId;
use oath_core::inference::{Modality, ModelConstraints, ProviderKind, ReasoningIntensity};
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::contract::ProviderAdapter;
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::google::{GoogleAdapter, GoogleDeployment};
use oath_inference::http::{HyperTransport, Reach};
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The key every loopback deployment is given.
pub const KEY: &str = "contract-suite-key-0123";

/// A wire format a live adapter speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// The Anthropic Messages API.
    Messages,
    /// OpenAI's Responses API.
    Responses,
    /// OpenAI's Responses API on a person's ChatGPT plan: streamed, with no
    /// output limit or sampling parameter, its tools in a namespace. Its server
    /// refuses what the plan route refuses.
    ResponsesPlan,
    /// Google's Interactions API.
    Interactions,
    /// The Chat Completions wire format a compatible server speaks.
    ChatCompletions,
}

impl Wire {
    /// Every wire format.
    pub const ALL: [Self; 5] = [
        Self::Messages,
        Self::Responses,
        Self::ResponsesPlan,
        Self::Interactions,
        Self::ChatCompletions,
    ];

    /// The provider kind whose adapter speaks it.
    #[must_use]
    pub const fn provider(self) -> ProviderKind {
        match self {
            Self::Messages => ProviderKind::Anthropic,
            Self::Responses | Self::ResponsesPlan => ProviderKind::Openai,
            Self::Interactions => ProviderKind::Google,
            Self::ChatCompletions => ProviderKind::OpenaiCompatible,
        }
    }

    const fn path(self) -> &'static str {
        match self {
            Self::Messages => "/v1/messages",
            Self::Responses | Self::ResponsesPlan => "/v1/responses",
            Self::Interactions => "/v1beta/interactions",
            Self::ChatCompletions => "/v1/chat/completions",
        }
    }

    /// The wire format its answers are written in: a plan's is the
    /// Responses API's.
    const fn format(self) -> Self {
        match self {
            Self::ResponsesPlan => Self::Responses,
            other => other,
        }
    }
}

/// The namespace a plan's server expects its tools in.
const PLAN_NAMESPACE: &str = "host";

/// What the plan route refuses in `body`, as OpenAI's preview limitations
/// list it, if anything: the parameter it would name.
fn plan_refuses(body: &Value) -> Option<String> {
    const UNSUPPORTED: [&str; 15] = [
        "background",
        "conversation",
        "max_output_tokens",
        "max_tool_calls",
        "metadata",
        "moderation",
        "multi_agent",
        "prompt",
        "prompt_cache_retention",
        "safety_identifier",
        "temperature",
        "top_logprobs",
        "top_p",
        "truncation",
        "user",
    ];
    if body["stream"] != true {
        return Some("stream".to_owned());
    }
    if body["store"] != false {
        return Some("store".to_owned());
    }
    if let Some(field) = UNSUPPORTED.iter().find(|f| body.get(**f).is_some()) {
        return Some((*field).to_owned());
    }
    if body.get("previous_response_id").is_some() {
        return Some("previous_response_id".to_owned());
    }
    if body["input"]
        .as_array()
        .is_some_and(|items| items.iter().any(|i| i["role"] == "system"))
    {
        return Some("input".to_owned());
    }
    if let Some(tools) = body["tools"].as_array()
        && tools.iter().any(|t| t["type"] != "namespace")
    {
        return Some("tools".to_owned());
    }
    None
}

/// How a loopback deployment answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    /// As a deployment that does everything the suite asks.
    Capable,
    /// As a server that refuses tools, a schema and a reasoning setting as
    /// parameters it does not know, as many local servers do, and answers
    /// plain text.
    TextOnly,
    /// With this status and an empty error body, to every request.
    Failing(u16),
    /// After this long, whatever is asked: for a timeout.
    Slow(Duration),
    /// By closing the connection without a reply.
    Hanging,
    /// As a capable deployment, except that a streamed answer ends before
    /// the event that ends it.
    StreamCut,
    /// As a capable deployment, except that a streamed answer reports an
    /// error after its first text.
    StreamError,
    /// As a capable deployment that ignores a request to stream, answering
    /// whole, as JSON.
    Unstreamed,
    /// As a capable deployment, except that a request offering a tool is
    /// answered with nothing, finished with no text and no call, in the
    /// wire's own form of an empty answer: as a plan route was seen to answer
    /// while it answered the rest.
    NothingWithATool,
    /// As a capable deployment whose model reasons and cannot turn its
    /// reasoning off: a request for the effort `none` is refused, as OpenAI
    /// refuses it of a model without that level, and every other answered. On
    /// the Messages API, `thinking` `disabled` is refused, as Anthropic refuses
    /// it of a model that always thinks; on Chat Completions it is a capable
    /// deployment.
    CannotStopReasoning,
    /// As a capable deployment that sets aside every reasoning item it is
    /// sent, saying why in `input_transformations`, as OpenAI does of one
    /// that follows a changed prefix, and as Anthropic drops a thinking block
    /// whose prefix changed (there). On Chat Completions it is a capable
    /// deployment.
    WithholdsReasoning,
    /// As a capable deployment that does not know reasoning state: a
    /// request that asks for it or carries a reasoning item is refused as
    /// an unknown parameter, as a server speaking the Responses API that is
    /// not OpenAI's might; on the Messages API one that carries thinking is
    /// refused for its block binding, as a server without the beta refuses it
    /// (there). On Chat Completions it is a capable deployment.
    RefusesReasoningState,
    /// As a capable deployment whose stream ends with a response listing
    /// none of the items it streamed whole: each item arrives only as its
    /// `response.output_item.done`, the shape the live check of 2026-11-21
    /// suggested of the ChatGPT plan. Only the Responses API streams items;
    /// on another wire it is a capable deployment.
    EndsBare,
    /// As a capable deployment whose model reasons none below `medium`: at
    /// `minimal` and `low` an answer holds no reasoning and its usage counts
    /// none, as a model asked to reason may answer a call that needs no
    /// thought. On the Messages API, at `low` an answer holds no thinking;
    /// on Chat Completions it is a capable deployment.
    ReasonsNoneBelowMedium,
    /// As a capable deployment whose model reasons, its usage counting the
    /// reasoning, and whose answers hold none of it: the shape of a provider
    /// that keeps a model's reasoning back. Only the Responses API counts
    /// reasoning apart; on another wire it is a capable deployment.
    HoldsReasoningBack,
    /// As a capable deployment whose model has no level above `high`: a
    /// request for the effort `xhigh` or `max` is refused, as OpenAI refuses
    /// a value a model lacks, and every other answered. On the Messages API the
    /// effort `xhigh` or `max` is refused as Anthropic refuses an effort a
    /// model lacks (there); on Chat Completions it is a capable deployment.
    TakesNoneAboveHigh,
    /// As a capable deployment whose model turns thinking off its own way,
    /// as Claude Sonnet 5.5 does: on the Messages API `thinking` `disabled` is
    /// refused in the words Anthropic refuses it with, naming `between_tools`;
    /// `between_tools` is answered, but refused with any other field in
    /// `thinking` or at the effort `xhigh` or `max`. On another wire it is a
    /// capable deployment.
    StopsThinkingBetweenTools,
}

/// What Claude Sonnet 5.5 answers `thinking` `disabled` with, as
/// Anthropic's migration guide quotes it and the live check of 2026-11-27
/// was answered.
pub const BETWEEN_TOOLS_REFUSAL: &str = "To turn thinking off on this model, send \"thinking\": \
     {\"type\": \"between_tools\"} instead of {\"type\": \"disabled\"}. The model does not \
     think before responding. The short updates it writes between tool calls come back as \
     thinking blocks.";

/// The encrypted reasoning a capable Responses stand-in gives with a call
/// asked at a level above `OFF`: what it takes back, unchanged, right before
/// that call, and refuses in any other form.
pub const ENCRYPTED_REASONING: &str = "gAAAA-contract-reasoning";

/// The reasoning item that carries it.
#[must_use]
pub fn reasoning_item() -> Value {
    json!({
        "type": "reasoning", "id": "rs_contract", "summary": [],
        "encrypted_content": ENCRYPTED_REASONING,
    })
}

/// The signature a capable Messages stand-in gives its thinking with, before
/// a call asked at a level above `OFF`: what it takes back, unchanged, right
/// before that call, and refuses in any other form.
pub const THINKING_SIGNATURE: &str = "EqQBCgIYAhIM-contract-thinking";

/// The thinking block that carries it.
#[must_use]
pub fn thinking_block() -> Value {
    json!({
        "type": "thinking", "thinking": "a prime to find, then the call",
        "signature": THINKING_SIGNATURE,
    })
}

/// The signature a capable Interactions stand-in gives its thought with, before each
/// answer asked at a level: what it takes back, unchanged, in the answer it came in,
/// and refuses in any other form.
pub const THOUGHT_SIGNATURE: &str = "EpoG-contract-thought";

/// The thought step that carries it.
#[must_use]
pub fn thought_step() -> Value {
    json!({ "type": "thought", "signature": THOUGHT_SIGNATURE })
}

/// What an Interactions server refuses of `body`, as Google's would: a call it did not
/// write, one whose thought does not come before it, or one with no result after it;
/// and a call it would keep.
fn steps_refused(wire: Wire, body: &Value) -> Option<Value> {
    if wire != Wire::Interactions {
        return None;
    }
    let refused =
        |message: &str| Some(json!({ "error": { "code": "invalid_request", "message": message } }));
    if body["store"] != false {
        return refused("the call would be kept");
    }
    let input = body["input"].as_array()?;
    let called: Vec<&Value> = input
        .iter()
        .filter(|step| step["type"] == "function_call")
        .collect();
    if called.is_empty() {
        return None;
    }
    if input.iter().filter(|step| **step == thought_step()).count() == 0 {
        return refused("Tool call part is missing thought_signature.");
    }
    let answered = |call: &&Value| {
        input
            .iter()
            .any(|step| step["type"] == "function_result" && step["call_id"] == call["id"])
    };
    if !called.iter().all(answered) {
        return refused("a function call has no result");
    }
    None
}

/// What a Messages server refuses of the thinking `received` carries, as
/// Anthropic's would: a block binding without its beta, a block not as it
/// gave it, or one that does not come right before a call.
fn thinking_refused(wire: Wire, received: &Received) -> Option<String> {
    if wire.format() != Wire::Messages {
        return None;
    }
    let body = &received.body;
    if body.pointer("/thinking/block_binding").is_some()
        && !received.beta(oath_inference::anthropic::THINKING_BINDING_BETA)
    {
        return Some("thinking.block_binding: Extra inputs are not permitted".to_owned());
    }
    let messages = body["messages"].as_array()?;
    messages.iter().enumerate().find_map(|(at, message)| {
        let content = message["content"].as_array()?;
        content.iter().enumerate().find_map(|(index, block)| {
            if block["type"] != "thinking" && block["type"] != "redacted_thinking" {
                return None;
            }
            if *block != thinking_block() || message["role"] != "assistant" {
                return Some(format!(
                    "messages.{at}.content.{index}: Invalid `signature` in `thinking` block"
                ));
            }
            (content.get(index + 1).map(|next| &next["type"]) != Some(&json!("tool_use"))).then(
                || {
                    format!(
                        "messages.{at}.content.{index}: a `thinking` block must come right \
                         before the `tool_use` it led to"
                    )
                },
            )
        })
    })
}

/// Each thinking block `body` carries, as the Messages API names its place.
fn thinking_paths(body: &Value) -> Vec<String> {
    body["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .enumerate()
        .flat_map(|(at, message)| {
            message["content"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .enumerate()
                .filter(|(_, block)| block["type"] == "thinking")
                .map(move |(index, _)| format!("messages.{at}.content.{index}"))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What a Responses server refuses of the reasoning items `body` carries, as
/// OpenAI's would: an item not as it gave it, or one that does not come
/// right before a call.
fn reasoning_refused(wire: Wire, body: &Value) -> Option<&'static str> {
    if wire.format() != Wire::Responses {
        return None;
    }
    let input = body["input"].as_array()?;
    input.iter().enumerate().find_map(|(at, item)| {
        if item["type"] != "reasoning" {
            return None;
        }
        if *item != reasoning_item() {
            return Some("The encrypted content for item rs_contract could not be verified.");
        }
        (input.get(at + 1).map(|next| &next["type"]) != Some(&json!("function_call")))
            .then_some("Item 'rs_contract' of type 'reasoning' was provided without its required following item.")
    })
}

/// Whether `body` asks for reasoning state or carries any.
fn stateful(body: &Value) -> bool {
    body.get("include").is_some()
        || body["input"]
            .as_array()
            .is_some_and(|input| input.iter().any(|item| item["type"] == "reasoning"))
}

/// A request a server received.
#[derive(Debug, Clone)]
pub struct Received {
    /// Its body.
    pub body: Value,
    /// Its headers, each name in lower case, the key's value left out.
    pub headers: Vec<(String, String)>,
}

impl Received {
    /// Whether it was sent under the Messages API's beta `name`.
    #[must_use]
    pub fn beta(&self, name: &str) -> bool {
        self.headers.iter().any(|(header, value)| {
            header == "anthropic-beta" && value.split(',').any(|beta| beta.trim() == name)
        })
    }
}

/// A loopback server speaking one wire format.
#[derive(Debug)]
pub struct Server {
    /// Where the adapter is pointed.
    pub url: String,
    received: Arc<Mutex<Vec<Received>>>,
}

impl Server {
    /// A server for `wire`, answering as `behaviour` says.
    ///
    /// # Panics
    ///
    /// If no loopback port can be bound.
    pub async fn start(wire: Wire, behaviour: Behaviour) -> Self {
        Self::serve(wire, behaviour, None).await
    }

    /// A server for `wire` answering every request with `body`, status 200:
    /// for an answer the suite's checks never draw, such as a refusal.
    ///
    /// # Panics
    ///
    /// If no loopback port can be bound.
    pub async fn start_with(wire: Wire, body: Value) -> Self {
        Self::serve(wire, Behaviour::Capable, Some((200, body))).await
    }

    /// A server for `wire` answering every request with `status` and
    /// `body`: a provider's own error, as a fixture of the error table
    /// gives it.
    ///
    /// # Panics
    ///
    /// If no loopback port can be bound.
    pub async fn start_answering(wire: Wire, status: u16, body: Value) -> Self {
        Self::serve(wire, Behaviour::Capable, Some((status, body))).await
    }

    async fn serve(wire: Wire, behaviour: Behaviour, fixed: Option<(u16, Value)>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let url = format!(
            "http://{}{}",
            listener.local_addr().expect("a bound address"),
            wire.path()
        );
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                let fixed = fixed.clone();
                tokio::spawn(async move {
                    let Some(received) = read_request(&mut socket).await else {
                        return;
                    };
                    let body = received.body.clone();
                    let thinking = thinking_refused(wire, &received);
                    let binding = received.beta(oath_inference::anthropic::THINKING_BINDING_BETA);
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(received);
                    let refused = (wire == Wire::ResponsesPlan)
                        .then(|| plan_refuses(&body))
                        .flatten();
                    let reasoning = reasoning_refused(wire, &body);
                    let steps = steps_refused(wire, &body);
                    let (status, reply) = match behaviour {
                        _ if refused.is_some() => (
                            400,
                            json!({ "error": {
                                "type": "invalid_request_error",
                                "code": "subscription_sharing_unsupported_capability",
                                "message": "unsupported on this route",
                                "param": refused,
                            }}),
                        ),
                        _ if fixed.is_some() => fixed.unwrap_or_default(),
                        Behaviour::RefusesReasoningState
                            if wire.format() == Wire::Responses && stateful(&body) =>
                        {
                            (
                                400,
                                json!({ "error": {
                                    "type": "invalid_request_error",
                                    "code": "unknown_parameter",
                                    "message": "Unknown parameter: 'include'.",
                                    "param": "include",
                                }}),
                            )
                        }
                        Behaviour::RefusesReasoningState
                            if wire.format() == Wire::Messages
                                && body.pointer("/thinking/block_binding").is_some() =>
                        {
                            (
                                400,
                                messages_error(
                                    "thinking.block_binding: Extra inputs are not permitted",
                                ),
                            )
                        }
                        Behaviour::RefusesReasoningState
                            if wire.format() == Wire::Messages
                                && body["messages"].to_string().contains("\"thinking\"") =>
                        {
                            (
                                400,
                                messages_error(
                                    "messages.1.content.0: Input tag 'thinking' found using \
                                     'type' does not match any of the expected tags",
                                ),
                            )
                        }
                        Behaviour::RefusesReasoningState
                            if wire == Wire::Interactions
                                && result_of_a_call(wire, &body, "").is_some() =>
                        {
                            (
                                400,
                                json!({ "error": {
                                    "code": "invalid_request",
                                    "message": "Tool call part is missing thought_signature.",
                                }}),
                            )
                        }
                        Behaviour::RefusesReasoningState => (200, answer(wire, &body)),
                        _ if steps.is_some() => (400, steps.unwrap_or_default()),
                        _ if thinking.is_some() => {
                            (400, messages_error(thinking.as_deref().unwrap_or_default()))
                        }
                        _ if reasoning.is_some() => (
                            400,
                            json!({ "error": {
                                "type": "invalid_request_error",
                                "code": "invalid_encrypted_content",
                                "message": reasoning,
                                "param": "input",
                            }}),
                        ),
                        Behaviour::WithholdsReasoning => {
                            let mut reply = answer(wire, &body);
                            let withheld: Vec<Value> = body["input"]
                                .as_array()
                                .map(Vec::as_slice)
                                .unwrap_or_default()
                                .iter()
                                .filter(|item| item["type"] == "reasoning")
                                .map(|item| {
                                    json!({
                                        "id": item["id"], "action": "removed",
                                        "reason": "prefix_mismatch", "type": "reasoning",
                                    })
                                })
                                .collect();
                            if wire.format() == Wire::Responses && !withheld.is_empty() {
                                reply["input_transformations"] = Value::Array(withheld);
                            }
                            if wire.format() == Wire::Messages && binding {
                                reply["input_transformations"] = thinking_paths(&body)
                                    .into_iter()
                                    .map(|path| {
                                        json!({
                                            "type": "thinking_dropped", "path": path,
                                            "reason": "prefix_binding_mismatch",
                                        })
                                    })
                                    .collect();
                            }
                            (200, reply)
                        }
                        Behaviour::Hanging => return,
                        Behaviour::Slow(delay) => {
                            tokio::time::sleep(delay).await;
                            (200, answer(wire, &body))
                        }
                        Behaviour::Failing(status) => (status, json!({})),
                        Behaviour::Capable
                        | Behaviour::StreamCut
                        | Behaviour::StreamError
                        | Behaviour::Unstreamed
                        | Behaviour::EndsBare => (200, answer(wire, &body)),
                        Behaviour::NothingWithATool
                            if body.get("tools").is_some_and(|t| !t.is_null()) =>
                        {
                            (200, Reply::Nothing.in_wire(wire.format()))
                        }
                        Behaviour::NothingWithATool => (200, answer(wire, &body)),
                        Behaviour::ReasonsNoneBelowMedium
                            if matches!(
                                body.pointer("/reasoning/effort").and_then(Value::as_str),
                                Some("minimal" | "low")
                            ) =>
                        {
                            (200, without_reasoning(answer(wire, &body), Some(0)))
                        }
                        Behaviour::ReasonsNoneBelowMedium
                            if wire.format() == Wire::Messages
                                && body.pointer("/output_config/effort") == Some(&json!("low")) =>
                        {
                            (200, without_reasoning(answer(wire, &body), Some(0)))
                        }
                        Behaviour::ReasonsNoneBelowMedium
                            if matches!(
                                body.pointer("/generation_config/thinking_level")
                                    .and_then(Value::as_str),
                                Some("minimal" | "low")
                            ) =>
                        {
                            (200, without_reasoning(answer(wire, &body), Some(0)))
                        }
                        Behaviour::ReasonsNoneBelowMedium => (200, answer(wire, &body)),
                        Behaviour::HoldsReasoningBack => {
                            (200, without_reasoning(answer(wire, &body), None))
                        }
                        Behaviour::CannotStopReasoning
                            if wire.format() == Wire::Messages
                                && body.pointer("/thinking/type") == Some(&json!("disabled")) =>
                        {
                            (
                                400,
                                messages_error(
                                    "thinking.type: 'disabled' is not supported for this model",
                                ),
                            )
                        }
                        Behaviour::CannotStopReasoning
                            if body.pointer("/reasoning/effort") == Some(&json!("none")) =>
                        {
                            (
                                400,
                                json!({ "error": {
                                    "type": "invalid_request_error",
                                    "code": "unsupported_value",
                                    "message": "Unsupported value: 'none' is not supported with this model.",
                                    "param": "reasoning.effort",
                                }}),
                            )
                        }
                        Behaviour::CannotStopReasoning => (200, answer(wire, &body)),
                        Behaviour::TakesNoneAboveHigh if wire.format() == Wire::Messages => {
                            match body
                                .pointer("/output_config/effort")
                                .and_then(Value::as_str)
                            {
                                Some(effort @ ("xhigh" | "max")) => (
                                    400,
                                    messages_error(&format!(
                                        "output_config.effort: '{effort}' is not supported for \
                                         this model"
                                    )),
                                ),
                                _ => (200, answer(wire, &body)),
                            }
                        }
                        Behaviour::StopsThinkingBetweenTools if wire.format() == Wire::Messages => {
                            let effort = body
                                .pointer("/output_config/effort")
                                .and_then(Value::as_str);
                            match body.pointer("/thinking/type").and_then(Value::as_str) {
                                Some("disabled") => (400, messages_error(BETWEEN_TOOLS_REFUSAL)),
                                Some("between_tools")
                                    if body["thinking"]
                                        .as_object()
                                        .is_some_and(|thinking| thinking.len() > 1) =>
                                {
                                    (
                                        400,
                                        messages_error(
                                            "thinking: no other field is permitted with type \
                                             'between_tools'",
                                        ),
                                    )
                                }
                                Some("between_tools")
                                    if matches!(effort, Some("xhigh" | "max")) =>
                                {
                                    (
                                        400,
                                        messages_error(&format!(
                                            "output_config.effort '{}' is not supported when thinking \
                                         is disabled on this model. Use effort 'high' or below, or \
                                         enable thinking.",
                                            effort.unwrap_or_default()
                                        )),
                                    )
                                }
                                _ => (200, answer(wire, &body)),
                            }
                        }
                        Behaviour::StopsThinkingBetweenTools => (200, answer(wire, &body)),
                        Behaviour::TakesNoneAboveHigh if wire == Wire::Interactions => {
                            match body
                                .pointer("/generation_config/thinking_level")
                                .and_then(Value::as_str)
                            {
                                Some("xhigh") => (
                                    400,
                                    json!({ "error": {
                                        "code": "invalid_request",
                                        "message": "thinking_level 'xhigh' is not supported",
                                    }}),
                                ),
                                _ => (200, answer(wire, &body)),
                            }
                        }
                        Behaviour::TakesNoneAboveHigh => {
                            match body.pointer("/reasoning/effort").and_then(Value::as_str) {
                                Some(effort @ ("xhigh" | "max")) => (
                                    400,
                                    json!({ "error": {
                                        "type": "invalid_request_error",
                                        "code": "unsupported_value",
                                        "message": format!(
                                            "Unsupported value: '{effort}' is not supported with this model."
                                        ),
                                        "param": "reasoning.effort",
                                    }}),
                                ),
                                _ => (200, answer(wire, &body)),
                            }
                        }
                        Behaviour::TextOnly => match unknown_parameter(wire, &body) {
                            Some(parameter) => (
                                400,
                                json!({ "error": { "message": format!("unknown parameter: {parameter}") } }),
                            ),
                            None => (200, answer(wire, &body)),
                        },
                    };
                    // Under the beta, every answer says what was dropped of
                    // the thinking sent, an empty list where nothing was, as
                    // Anthropic's does.
                    let mut reply = reply;
                    if status == 200
                        && wire.format() == Wire::Messages
                        && binding
                        && reply.get("input_transformations").is_none()
                    {
                        reply["input_transformations"] = json!([]);
                    }
                    // A request to stream is answered as the wire streams:
                    // the same answer, as events, written in two pieces so an
                    // event is split across reads.
                    let streaming = status == 200
                        && body["stream"] == true
                        && behaviour != Behaviour::Unstreamed;
                    let (kind, payload) = if streaming {
                        let whole =
                            streamed(wire.format(), &reply, behaviour == Behaviour::EndsBare);
                        let payload = match behaviour {
                            Behaviour::StreamCut => cut(wire.format(), &whole),
                            Behaviour::StreamError => broken(wire.format(), &whole),
                            _ => whole,
                        };
                        ("text/event-stream", payload)
                    } else {
                        ("application/json", reply.to_string())
                    };
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\n\
                         content-length: {}\r\nrequest-id: req_contract\r\n\
                         x-request-id: req_contract\r\nconnection: close\r\n\r\n",
                        payload.len()
                    );
                    let (first, rest) = payload.split_at(payload.len() / 2);
                    let _ = socket.write_all(format!("{head}{first}").as_bytes()).await;
                    let _ = socket.flush().await;
                    if streaming {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    let _ = socket.write_all(rest.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, received }
    }

    /// What it has received, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<Received> {
        self.received
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// One piece of a fixture's raw answer: bytes written as they are, or a wait before
/// the next.
#[derive(Debug, Clone)]
pub enum Frame {
    /// These bytes, written as one piece.
    Bytes(String),
    /// A pause of this long.
    Wait(Duration),
}

impl Frame {
    /// One server-sent event, `data:` its `data` and `event:` its `name`
    /// where it has one.
    #[must_use]
    pub fn event(name: Option<&str>, data: &Value) -> Self {
        let mut out = String::new();
        if let Some(name) = name {
            out.push_str(&format!("event: {name}\n"));
        }
        out.push_str(&format!("data: {data}\n\n"));
        Self::Bytes(out)
    }

    /// Chat Completions' `data: [DONE]`.
    #[must_use]
    pub fn done() -> Self {
        Self::Bytes("data: [DONE]\n\n".to_owned())
    }

    /// A comment, which a server sends to keep its connection alive.
    #[must_use]
    pub fn comment() -> Self {
        Self::Bytes(": keep-alive\n\n".to_owned())
    }
}

/// How a raw fixture's body ends once its frames are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The connection closes: the body ends.
    Close,
    /// The connection is held open, and nothing more is sent: a server
    /// that went quiet.
    Hold,
}

impl Server {
    /// A server for `wire` answering every request with `frames`, written
    /// in order with their pauses under a `content_type` head with no
    /// length, the body ending as `ending` says.
    ///
    /// # Panics
    ///
    /// If no loopback port can be bound.
    pub async fn start_frames(
        wire: Wire,
        content_type: &'static str,
        frames: Vec<Frame>,
        ending: Ending,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let url = format!(
            "http://{}{}",
            listener.local_addr().expect("a bound address"),
            wire.path()
        );
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                let frames = frames.clone();
                tokio::spawn(async move {
                    let Some(received) = read_request(&mut socket).await else {
                        return;
                    };
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(received);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\n\
                         x-request-id: req_frames\r\nconnection: close\r\n\r\n"
                    );
                    if socket.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = socket.flush().await;
                    for frame in frames {
                        match frame {
                            Frame::Bytes(bytes) => {
                                if socket.write_all(bytes.as_bytes()).await.is_err() {
                                    return;
                                }
                                let _ = socket.flush().await;
                            }
                            Frame::Wait(wait) => tokio::time::sleep(wait).await,
                        }
                    }
                    match ending {
                        Ending::Close => {
                            let _ = socket.shutdown().await;
                        }
                        // Held until the client goes, reading what it sends,
                        // so a quiet server is quiet and never closed.
                        Ending::Hold => {
                            let mut sink = [0u8; 256];
                            while socket.read(&mut sink).await.is_ok_and(|n| n > 0) {}
                        }
                    }
                });
            }
        });
        Self { url, received }
    }
}

impl Server {
    /// A Chat Completions server whose window is `window` tokens, counting
    /// four bytes a token as a tokenizer of English does, that keeps only
    /// the end of a longer prompt and says nothing of it, as some local
    /// servers do. It answers with the word it was asked to remember where it
    /// kept it, and reports the prompt it kept as its usage.
    ///
    /// # Panics
    ///
    /// If no loopback port can be bound.
    pub async fn start_window(window: u64) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let url = format!(
            "http://{}{}",
            listener.local_addr().expect("a bound address"),
            Wire::ChatCompletions.path()
        );
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let Some(received) = read_request(&mut socket).await else {
                        return;
                    };
                    let body = received.body.clone();
                    let prompt: String = body["messages"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|m| m["content"].as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(received);
                    let tokens = (prompt.len() as u64).div_ceil(4);
                    let kept = if tokens > window {
                        let cut = prompt.len() - usize::try_from(window * 4).unwrap_or(0);
                        let cut = (cut..prompt.len())
                            .find(|i| prompt.is_char_boundary(*i))
                            .unwrap_or(prompt.len());
                        &prompt[cut..]
                    } else {
                        prompt.as_str()
                    };
                    let said = if kept.contains(oath_inference::probe::WINDOW_SENTINEL) {
                        oath_inference::probe::WINDOW_SENTINEL
                    } else {
                        "I was given no word"
                    };
                    let reply = json!({
                        "id": "chatcmpl-window", "object": "chat.completion",
                        "choices": [{ "index": 0, "message": { "role": "assistant", "content": said },
                                      "finish_reason": "stop" }],
                        "usage": { "prompt_tokens": tokens.min(window), "completion_tokens": 3,
                                   "total_tokens": tokens.min(window) + 3 }
                    })
                    .to_string();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n",
                        reply.len()
                    );
                    let _ = socket.write_all(format!("{head}{reply}").as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, received }
    }
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<Received> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head_end, length, headers) = loop {
        let n = socket.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
            let headers: Vec<(String, String)> = head
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_owned()))
                .filter(|(name, _)| name != "x-api-key" && name != "authorization")
                .collect();
            let length = headers
                .iter()
                .find(|(name, _)| name == "content-length")
                .and_then(|(_, v)| v.parse::<usize>().ok())
                .unwrap_or(0);
            break (end + 4, length, headers);
        }
    };
    while buffer.len() < head_end + length {
        let n = socket.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    Some(Received {
        body: serde_json::from_slice(&buffer[head_end..]).unwrap_or(Value::Null),
        headers,
    })
}

/// The Messages API's refusal of an invalid request, `message` its words.
fn messages_error(message: &str) -> Value {
    json!({ "type": "error", "error": { "type": "invalid_request_error", "message": message } })
}

/// The parameter a text-only server does not know, if `body` sends one.
fn unknown_parameter(wire: Wire, body: &Value) -> Option<&'static str> {
    let has = |key: &str| body.get(key).is_some_and(|v| !v.is_null());
    match wire.format() {
        Wire::Messages => {
            if image_in(body, "image") {
                Some("image")
            } else if image_in(body, "document") {
                Some("document")
            } else if has("tools") {
                Some("tools")
            } else if body.pointer("/output_config/format").is_some() {
                Some("output_config.format")
            } else if body.pointer("/output_config/effort").is_some() {
                Some("output_config.effort")
            } else {
                None
            }
        }
        Wire::Responses => {
            if image_in(body, "input_image") {
                Some("input_image")
            } else if image_in(body, "input_file") {
                Some("input_file")
            } else if has("tools") {
                Some("tools")
            } else if body.pointer("/text/format").is_some() {
                Some("text.format")
            } else if has("reasoning") {
                Some("reasoning")
            } else {
                None
            }
        }
        Wire::Interactions => {
            if image_in(body, "image") {
                Some("image")
            } else if image_in(body, "document") {
                Some("document")
            } else if has("tools") {
                Some("tools")
            } else if has("response_format") {
                Some("response_format")
            } else if body.pointer("/generation_config/thinking_level").is_some() {
                Some("thinking_level")
            } else {
                None
            }
        }
        Wire::ChatCompletions if image_in(body, "image_url") => Some("image_url"),
        Wire::ChatCompletions if image_in(body, "file") => Some("file"),
        Wire::ChatCompletions => ["tools", "response_format", "reasoning_effort"]
            .into_iter()
            .find(|key| has(key)),
        Wire::ResponsesPlan => unreachable!("a plan's format is the Responses API's"),
    }
}

/// Whether any message or input of `body` holds a content part of `kind`,
/// at any depth, a tool result's own content among them: an image, which a
/// server answering text alone does not take.
fn image_in(body: &Value, kind: &str) -> bool {
    fn holds(parts: &Value, kind: &str) -> bool {
        parts.as_array().is_some_and(|parts| {
            parts
                .iter()
                .any(|part| part["type"] == kind || holds(&part["content"], kind))
        })
    }
    ["messages", "input"].iter().any(|list| {
        body[*list].as_array().is_some_and(|items| {
            items
                .iter()
                .any(|item| holds(&item["content"], kind) || holds(&item["result"], kind))
        })
    })
}

/// Where `body`, a request in `wire`'s format, carries a call's result in
/// the wire's own form, its text holding `needle`, after the call it
/// answers under the same identity: the result's place in its list, the call's
/// identity, and the result. On a plan, the call names the namespace its tools
/// are offered in.
#[must_use]
pub fn result_of_a_call<'b>(
    wire: Wire,
    body: &'b Value,
    needle: &str,
) -> Option<(usize, String, &'b Value)> {
    match wire.format() {
        Wire::Messages => {
            let messages = body["messages"].as_array()?;
            messages
                .iter()
                .enumerate()
                .skip(1)
                .find_map(|(at, message)| {
                    let asked = &messages[at - 1];
                    if message["role"] != "user" || asked["role"] != "assistant" {
                        return None;
                    }
                    message["content"].as_array()?.iter().find_map(|block| {
                        let id = block["tool_use_id"].as_str()?;
                        let text = block["content"].as_array()?.first()?["text"].as_str()?;
                        let called = asked["content"]
                            .as_array()?
                            .iter()
                            .any(|used| used["type"] == "tool_use" && used["id"] == id);
                        (block["type"] == "tool_result" && text.contains(needle) && called)
                            .then(|| (at, id.to_owned(), block))
                    })
                })
        }
        Wire::Responses | Wire::ResponsesPlan => {
            let input = body["input"].as_array()?;
            input.iter().enumerate().find_map(|(at, item)| {
                let id = item["call_id"].as_str()?;
                let called = input[..at].iter().any(|call| {
                    call["type"] == "function_call"
                        && call["call_id"] == id
                        && (wire != Wire::ResponsesPlan || call["namespace"] == PLAN_NAMESPACE)
                });
                // Its text, alone or before the picture it shows.
                let output = item["output"]
                    .as_str()
                    .or_else(|| item["output"][0]["text"].as_str())?;
                (item["type"] == "function_call_output" && output.contains(needle) && called)
                    .then(|| (at, id.to_owned(), item))
            })
        }
        Wire::Interactions => {
            let input = body["input"].as_array()?;
            input.iter().enumerate().find_map(|(at, step)| {
                let id = step["call_id"].as_str()?;
                let called = input[..at]
                    .iter()
                    .any(|call| call["type"] == "function_call" && call["id"] == id);
                // Its text, alone or before the picture it shows.
                let output = step["result"]
                    .as_str()
                    .or_else(|| step["result"][0]["text"].as_str())?;
                (step["type"] == "function_result" && output.contains(needle) && called)
                    .then(|| (at, id.to_owned(), step))
            })
        }
        Wire::ChatCompletions => {
            let messages = body["messages"].as_array()?;
            messages.iter().enumerate().find_map(|(at, message)| {
                let id = message["tool_call_id"].as_str()?;
                let called = messages[..at].iter().any(|asked| {
                    asked["role"] == "assistant"
                        && asked["tool_calls"]
                            .as_array()
                            .is_some_and(|calls| calls.iter().any(|call| call["id"] == id))
                });
                (message["role"] == "tool"
                    && message["content"].as_str()?.contains(needle)
                    && called)
                    .then(|| (at, id.to_owned(), message))
            })
        }
    }
}

/// What a capable deployment answers `body` with, in `wire`'s format.
fn answer(wire: Wire, body: &Value) -> Value {
    let text = body.to_string();
    let schema = match wire.format() {
        Wire::Messages => body.pointer("/output_config/format").is_some(),
        Wire::Responses | Wire::ResponsesPlan => body.pointer("/text/format").is_some(),
        Wire::Interactions | Wire::ChatCompletions => body.get("response_format").is_some(),
    };
    let tools = body.get("tools").is_some_and(|t| !t.is_null());
    let answered = result_of_a_call(wire, body, "the code word is lantern").is_some()
        || text.contains("the result of your call contract_echo")
            && text.contains("the code word is lantern");
    let reply = if schema {
        Reply::Text(json!({ "word": "oath", "count": 3 }).to_string())
    } else if answered {
        // Answered only from a result sent with its call: as the wire pairs
        // them, or where a renderer sends no pair, headed by its call in the
        // user input.
        Reply::Text("lantern".to_owned())
    } else if tools && text.contains("Call the tool contract_echo") {
        Reply::Call("contract_echo", json!({ "text": "oath" }))
    } else if tools && text.contains("Call the tool contract_sum") {
        Reply::Call("contract_sum", json!({ "a": 2, "b": 3 }))
    } else if text.contains("What colour is the image") {
        // Named only if the image is where the wire documents one, its bytes
        // whole, with the result of the call that showed it.
        Reply::Text(if shown_beside_its_result(wire, body) {
            "red".to_owned()
        } else {
            "I was shown no image".to_owned()
        })
    } else if text.contains("Which word does the document") {
        Reply::Text(if shows_the_document(wire, body) {
            oath_inference::probe::CHECK_PDF_WORD.to_owned()
        } else {
            "I was shown no document".to_owned()
        })
    } else {
        Reply::Text("READY".to_owned())
    };
    let mut reply = reply.in_wire(wire.format());
    // A model that reasons gives its reasoning, encrypted, before each call:
    // asked at a level above `OFF`.
    let reasons = body
        .pointer("/reasoning/effort")
        .and_then(Value::as_str)
        .is_some_and(|effort| effort != "none");
    if wire.format() == Wire::Responses
        && reasons
        && let Some(output) = reply["output"].as_array_mut()
        && output.iter().any(|item| item["type"] == "function_call")
    {
        output.insert(0, reasoning_item());
        reply["usage"]["output_tokens_details"]["reasoning_tokens"] = json!(12);
    }
    // A model thinking adaptively gives its thinking, signed, before each
    // call.
    if wire.format() == Wire::Messages
        && body.pointer("/thinking/type") == Some(&json!("adaptive"))
        && let Some(content) = reply["content"].as_array_mut()
        && content.iter().any(|block| block["type"] == "tool_use")
    {
        content.insert(0, thinking_block());
    }
    // One asked at a level gives its thought, signed, before all else.
    if wire == Wire::Interactions
        && body.pointer("/generation_config/thinking_level").is_some()
        && let Some(steps) = reply["steps"].as_array_mut()
    {
        steps.insert(0, thought_step());
        reply["usage"]["total_thought_tokens"] = json!(12);
    }
    // A plan's calls come back in the namespace its tools were offered in.
    if wire == Wire::ResponsesPlan
        && let Some(output) = reply["output"].as_array_mut()
    {
        for item in output.iter_mut().filter(|i| i["type"] == "function_call") {
            item["namespace"] = json!(PLAN_NAMESPACE);
        }
    }
    reply
}

/// `reply`, a Responses answer, holding no reasoning item, its usage
/// counting `counted` reasoning tokens where given and what it counted
/// otherwise. An answer on another wire holds none, and is unchanged.
fn without_reasoning(mut reply: Value, counted: Option<u64>) -> Value {
    if let Some(content) = reply.get_mut("content").and_then(Value::as_array_mut) {
        content.retain(|block| block["type"] != "thinking");
        return reply;
    }
    if let Some(steps) = reply.get_mut("steps").and_then(Value::as_array_mut) {
        steps.retain(|step| step["type"] != "thought");
        if let Some(counted) = counted {
            reply["usage"]["total_thought_tokens"] = json!(counted);
        }
        return reply;
    }
    let Some(output) = reply.get_mut("output").and_then(Value::as_array_mut) else {
        return reply;
    };
    output.retain(|item| item["type"] != "reasoning");
    if let Some(counted) = counted {
        reply["usage"]["output_tokens_details"]["reasoning_tokens"] = json!(counted);
    }
    reply
}

/// Whether `body`, a request in `wire`'s format, carries the suite's document in the form
/// that wire documents.
#[must_use]
pub fn shows_the_document(wire: Wire, body: &Value) -> bool {
    use base64::Engine as _;
    let data = base64::engine::general_purpose::STANDARD.encode(oath_inference::probe::CHECK_PDF);
    let url = format!("data:application/pdf;base64,{data}");
    let document = match wire.format() {
        Wire::Messages => json!({ "type": "document", "title": "word.pdf", "source": {
            "type": "base64", "media_type": "application/pdf", "data": data } }),
        Wire::Responses | Wire::ResponsesPlan => json!({
            "type": "input_file", "filename": "word.pdf", "file_data": url, "detail": "auto" }),
        Wire::Interactions => json!({
            "type": "document", "mime_type": "application/pdf", "data": data }),
        Wire::ChatCompletions => json!({
            "type": "file", "file": { "filename": "word.pdf", "file_data": url } }),
    };
    // What marks it for a cache is beside what it is.
    fn holds(value: &Value, document: &Value) -> bool {
        match value {
            Value::Array(all) => all.iter().any(|one| holds(one, document)),
            Value::Object(all) => {
                document.as_object().is_some_and(|document| {
                    document
                        .iter()
                        .all(|(key, said)| all.get(key) == Some(said))
                }) || all.values().any(|one| holds(one, document))
            }
            _ => false,
        }
    }
    holds(body, &document)
}

/// Whether `body`, a request in `wire`'s format, carries the suite's image
/// in the form that wire documents, with the result that showed it. Sent
/// with its call: within its `tool_result`, after its text, on the Messages
/// API; and on the others, whose tool results carry text alone, in the user
/// message after that answer's results, after a line naming the call. A result
/// in the user input, one that answers no call or whose call cannot go as a
/// pair: right after the text part that ends it.
#[must_use]
pub fn shown_beside_its_result(wire: Wire, body: &Value) -> bool {
    use base64::Engine as _;
    let data = base64::engine::general_purpose::STANDARD.encode(oath_inference::probe::CHECK_IMAGE);
    let url = format!("data:image/png;base64,{data}");
    let is_image = |part: &Value| match wire.format() {
        Wire::Messages => {
            part["type"] == "image"
                && part["source"]["type"] == "base64"
                && part["source"]["media_type"] == "image/png"
                && part["source"]["data"] == data.as_str()
        }
        Wire::Responses | Wire::ResponsesPlan => {
            part["type"] == "input_image" && part["image_url"] == url.as_str()
        }
        Wire::Interactions => {
            part["type"] == "image"
                && part["mime_type"] == "image/png"
                && part["data"] == data.as_str()
        }
        Wire::ChatCompletions => {
            part["type"] == "image_url" && part["image_url"]["url"] == url.as_str()
        }
    };
    let Some((at, id, result)) =
        result_of_a_call(wire, body, oath_inference::probe::CHECK_IMAGE_RESULT)
    else {
        let (parts, text_kind) = match wire.format() {
            Wire::Messages => (&body["messages"][0]["content"], "text"),
            Wire::Responses | Wire::ResponsesPlan => (
                body["input"]
                    .as_array()
                    .and_then(|items| items.iter().find(|item| item["role"] == "user"))
                    .map_or(&Value::Null, |item| &item["content"]),
                "input_text",
            ),
            Wire::Interactions => (&body["input"][0]["content"], "text"),
            Wire::ChatCompletions => (
                body["messages"]
                    .as_array()
                    .and_then(|m| m.iter().find(|m| m["role"] == "user"))
                    .map_or(&Value::Null, |m| &m["content"]),
                "text",
            ),
        };
        return parts.as_array().is_some_and(|parts| {
            parts.windows(2).any(|pair| {
                pair[0]["type"] == text_kind
                    && pair[0]["text"].as_str().is_some_and(|text| {
                        text.ends_with("</tool_observation>")
                            && text.contains(oath_inference::probe::CHECK_IMAGE_RESULT)
                    })
                    && is_image(&pair[1])
            })
        });
    };
    let (list, text_kind) = match wire.format() {
        Wire::Messages => {
            return result["content"].as_array().is_some_and(|parts| {
                parts.windows(2).any(|pair| {
                    pair[0]["type"] == "text"
                        && pair[0]["text"].as_str().is_some_and(|text| {
                            text.contains(oath_inference::probe::CHECK_IMAGE_RESULT)
                        })
                        && is_image(&pair[1])
                })
            });
        }
        // Inside the result that shows it, after its text.
        Wire::Responses | Wire::ResponsesPlan => {
            return result["output"].as_array().is_some_and(|parts| {
                parts.len() == 2 && parts[0]["type"] == "input_text" && is_image(&parts[1])
            });
        }
        Wire::Interactions => {
            return result["result"].as_array().is_some_and(|parts| {
                parts.len() == 2 && parts[0]["type"] == "text" && is_image(&parts[1])
            });
        }
        Wire::ChatCompletions => (&body["messages"], "text"),
    };
    list.as_array()
        .and_then(|items| items[at + 1..].iter().find(|item| item["role"] == "user"))
        .and_then(|shown| shown["content"].as_array())
        .is_some_and(|parts| {
            parts.windows(2).any(|pair| {
                pair[0]["type"] == text_kind
                    && pair[0]["text"]
                        .as_str()
                        .is_some_and(|text| text.contains(id.as_str()))
                    && is_image(&pair[1])
            })
        })
}

enum Reply {
    Text(String),
    Call(&'static str, Value),
    /// A finished answer with nothing in it.
    Nothing,
}

impl Reply {
    fn in_wire(self, wire: Wire) -> Value {
        match (wire, self) {
            (Wire::Messages, Self::Nothing) => messages(json!([]), "end_turn"),
            (Wire::Responses, Self::Nothing) => responses(json!([])),
            (Wire::ChatCompletions, Self::Nothing) => {
                completion(json!({ "role": "assistant", "content": null }), "stop")
            }
            (Wire::Messages, Self::Text(text)) => {
                messages(json!([{ "type": "text", "text": text }]), "end_turn")
            }
            (Wire::Messages, Self::Call(name, input)) => messages(
                json!([{ "type": "tool_use", "id": "toolu_1", "name": name, "input": input }]),
                "tool_use",
            ),
            (Wire::Responses, Self::Text(text)) => responses(json!([{
                "type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                "content": [{ "type": "output_text", "text": text, "annotations": [] }]
            }])),
            (Wire::Responses, Self::Call(name, input)) => responses(json!([{
                "type": "function_call", "id": "fc_1", "call_id": "call_1", "name": name,
                "arguments": input.to_string(), "status": "completed"
            }])),
            (Wire::ChatCompletions, Self::Text(text)) => {
                completion(json!({ "role": "assistant", "content": text }), "stop")
            }
            (Wire::ResponsesPlan, _) => unreachable!("a plan's format is the Responses API's"),
            (Wire::Interactions, Self::Nothing) => interaction(json!([]), "completed"),
            (Wire::Interactions, Self::Text(text)) => interaction(
                json!([{ "type": "model_output",
                         "content": [{ "type": "text", "text": text }] }]),
                "completed",
            ),
            (Wire::Interactions, Self::Call(name, input)) => interaction(
                json!([{ "type": "function_call", "id": "call_1", "name": name,
                         "arguments": input }]),
                "requires_action",
            ),
            (Wire::ChatCompletions, Self::Call(name, input)) => completion(
                json!({
                    "role": "assistant", "content": null,
                    "tool_calls": [{
                        "id": "call_1", "type": "function",
                        "function": { "name": name, "arguments": input.to_string() }
                    }]
                }),
                "tool_calls",
            ),
        }
    }
}

/// A whole answer in `wire`'s format, as that wire streams it: every text
/// and every argument in two deltas, then the event that ends the stream,
/// on the Responses API its response listing no items where `bare`.
fn streamed(wire: Wire, reply: &Value, bare: bool) -> String {
    let halves = |text: &str| -> Vec<String> {
        let cut = text
            .char_indices()
            .nth(text.chars().count() / 2)
            .map_or(text.len(), |(i, _)| i);
        vec![text[..cut].to_owned(), text[cut..].to_owned()]
    };
    let mut out = String::new();
    let mut event = |name: Option<&str>, data: &Value| {
        if let Some(name) = name {
            out.push_str(&format!("event: {name}\n"));
        }
        out.push_str(&format!("data: {data}\n\n"));
    };
    match wire.format() {
        Wire::ResponsesPlan => unreachable!("a plan's format is the Responses API's"),
        Wire::Messages => {
            event(
                Some("message_start"),
                &json!({
                    "type": "message_start",
                    "message": { "id": reply["id"], "type": "message", "role": "assistant",
                                 "content": [], "usage": { "input_tokens": reply["usage"]["input_tokens"], "output_tokens": 1 },
                                 "input_transformations": reply.get("input_transformations") }
                }),
            );
            event(Some("ping"), &json!({ "type": "ping" }));
            for (index, block) in reply["content"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                match block["type"].as_str() {
                    Some("thinking") => {
                        event(
                            Some("content_block_start"),
                            &json!({ "type": "content_block_start", "index": index, "content_block": { "type": "thinking", "thinking": "", "signature": "" } }),
                        );
                        for piece in halves(block["thinking"].as_str().unwrap_or_default()) {
                            event(
                                Some("content_block_delta"),
                                &json!({ "type": "content_block_delta", "index": index, "delta": { "type": "thinking_delta", "thinking": piece } }),
                            );
                        }
                        event(
                            Some("content_block_delta"),
                            &json!({ "type": "content_block_delta", "index": index, "delta": { "type": "signature_delta", "signature": block["signature"] } }),
                        );
                    }
                    Some("text") => {
                        event(
                            Some("content_block_start"),
                            &json!({ "type": "content_block_start", "index": index, "content_block": { "type": "text", "text": "" } }),
                        );
                        for piece in halves(block["text"].as_str().unwrap_or_default()) {
                            event(
                                Some("content_block_delta"),
                                &json!({ "type": "content_block_delta", "index": index, "delta": { "type": "text_delta", "text": piece } }),
                            );
                        }
                    }
                    _ => {
                        event(
                            Some("content_block_start"),
                            &json!({ "type": "content_block_start", "index": index, "content_block": { "type": "tool_use", "id": block["id"], "name": block["name"], "input": {} } }),
                        );
                        for piece in halves(&block["input"].to_string()) {
                            event(
                                Some("content_block_delta"),
                                &json!({ "type": "content_block_delta", "index": index, "delta": { "type": "input_json_delta", "partial_json": piece } }),
                            );
                        }
                    }
                }
                event(
                    Some("content_block_stop"),
                    &json!({ "type": "content_block_stop", "index": index }),
                );
            }
            event(
                Some("message_delta"),
                &json!({ "type": "message_delta", "delta": { "stop_reason": reply["stop_reason"] }, "usage": { "output_tokens": reply["usage"]["output_tokens"] } }),
            );
            event(Some("message_stop"), &json!({ "type": "message_stop" }));
        }
        Wire::Responses => {
            event(
                Some("response.created"),
                &json!({ "type": "response.created", "response": { "id": reply["id"], "status": "in_progress" } }),
            );
            for (index, item) in reply["output"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                let added = if item["type"] == "function_call" {
                    json!({ "type": "function_call", "id": item["id"], "call_id": item["call_id"], "name": item["name"], "arguments": "" })
                } else {
                    json!({ "type": item["type"], "id": item["id"] })
                };
                event(
                    Some("response.output_item.added"),
                    &json!({ "type": "response.output_item.added", "output_index": index, "item": added }),
                );
                if item["type"] == "function_call" {
                    for piece in halves(item["arguments"].as_str().unwrap_or_default()) {
                        event(
                            Some("response.function_call_arguments.delta"),
                            &json!({ "type": "response.function_call_arguments.delta", "output_index": index, "item_id": item["id"], "delta": piece }),
                        );
                    }
                } else {
                    for part in item["content"].as_array().cloned().unwrap_or_default() {
                        if part["type"] == "output_text" {
                            for piece in halves(part["text"].as_str().unwrap_or_default()) {
                                event(
                                    Some("response.output_text.delta"),
                                    &json!({ "type": "response.output_text.delta", "output_index": index, "item_id": item["id"], "content_index": 0, "delta": piece }),
                                );
                            }
                        }
                    }
                }
                event(
                    Some("response.output_item.done"),
                    &json!({ "type": "response.output_item.done", "output_index": index, "item": item }),
                );
            }
            let terminal = match reply["status"].as_str() {
                Some("incomplete") => "response.incomplete",
                Some("failed") => "response.failed",
                _ => "response.completed",
            };
            let mut ending = reply.clone();
            if bare {
                ending["output"] = json!([]);
            }
            event(
                Some(terminal),
                &json!({ "type": terminal, "response": ending }),
            );
        }
        Wire::Interactions => {
            event(
                Some("interaction.created"),
                &json!({ "event_type": "interaction.created",
                         "interaction": { "id": reply["id"], "status": "in_progress" } }),
            );
            for (index, step) in reply["steps"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                let mut begun = json!({ "type": step["type"] });
                let deltas: Vec<Value> = match step["type"].as_str().unwrap_or_default() {
                    "thought" => vec![json!({ "type": "thought_signature",
                                              "signature": step["signature"] })],
                    "function_call" => {
                        begun["id"] = step["id"].clone();
                        begun["name"] = step["name"].clone();
                        begun["arguments"] = json!({});
                        halves(&step["arguments"].to_string())
                            .into_iter()
                            .map(|piece| json!({ "type": "arguments_delta", "arguments": piece }))
                            .collect()
                    }
                    _ => halves(step["content"][0]["text"].as_str().unwrap_or_default())
                        .into_iter()
                        .map(|piece| json!({ "type": "text", "text": piece }))
                        .collect(),
                };
                event(
                    Some("step.start"),
                    &json!({ "event_type": "step.start", "index": index, "step": begun }),
                );
                for delta in deltas {
                    event(
                        Some("step.delta"),
                        &json!({ "event_type": "step.delta", "index": index, "delta": delta }),
                    );
                }
                event(
                    Some("step.stop"),
                    &json!({ "event_type": "step.stop", "index": index }),
                );
            }
            let mut ending = reply.clone();
            if let Some(ending) = ending.as_object_mut() {
                ending.remove("steps");
            }
            event(
                Some("interaction.completed"),
                &json!({ "event_type": "interaction.completed", "interaction": ending }),
            );
            out.push_str("event: done\ndata: [DONE]\n\n");
        }
        Wire::ChatCompletions => {
            let id = &reply["id"];
            let choice = &reply["choices"][0];
            let message = &choice["message"];
            event(
                None,
                &json!({ "id": id, "choices": [{ "index": 0, "delta": { "role": "assistant" }, "finish_reason": null }] }),
            );
            if let Some(text) = message["content"].as_str() {
                for piece in halves(text) {
                    event(
                        None,
                        &json!({ "id": id, "choices": [{ "index": 0, "delta": { "content": piece }, "finish_reason": null }] }),
                    );
                }
            }
            if let Some(refusal) = message["refusal"].as_str() {
                event(
                    None,
                    &json!({ "id": id, "choices": [{ "index": 0, "delta": { "refusal": refusal }, "finish_reason": null }] }),
                );
            }
            for (index, call) in message["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                event(
                    None,
                    &json!({ "id": id, "choices": [{ "index": 0, "delta": { "tool_calls": [{ "index": index, "id": call["id"], "type": "function", "function": { "name": call["function"]["name"], "arguments": "" } }] }, "finish_reason": null }] }),
                );
                let arguments = call["function"]["arguments"]
                    .as_str()
                    .map_or_else(|| call["function"]["arguments"].to_string(), str::to_owned);
                for piece in halves(&arguments) {
                    event(
                        None,
                        &json!({ "id": id, "choices": [{ "index": 0, "delta": { "tool_calls": [{ "index": index, "function": { "arguments": piece } }] }, "finish_reason": null }] }),
                    );
                }
            }
            event(
                None,
                &json!({ "id": id, "choices": [{ "index": 0, "delta": {}, "finish_reason": choice["finish_reason"] }] }),
            );
            if reply["usage"].is_object() {
                event(
                    None,
                    &json!({ "id": id, "choices": [], "usage": reply["usage"] }),
                );
            }
            out.push_str("data: [DONE]\n\n");
        }
    }
    out
}

/// `whole` without the event that ends it, and what follows it.
fn cut(wire: Wire, whole: &str) -> String {
    let marker = match wire.format() {
        Wire::ResponsesPlan => unreachable!("a plan's format is the Responses API's"),
        Wire::Messages => "event: message_stop",
        Wire::Responses => "event: response.completed",
        Wire::Interactions => "event: interaction.completed",
        // A finish reason ends a Chat Completions answer even without
        // `[DONE]`, so the cut is before it.
        Wire::ChatCompletions => "\"finish_reason\":\"",
    };
    let at = whole.find(marker).expect("the stream has its ending");
    let start = whole[..at].rfind("\n\n").map_or(0, |i| i + 2);
    whole[..start].to_owned()
}

/// `whole` up to its first text, then the wire's error event.
fn broken(wire: Wire, whole: &str) -> String {
    let marker = match wire.format() {
        Wire::ResponsesPlan => unreachable!("a plan's format is the Responses API's"),
        Wire::Messages => "text_delta",
        Wire::Responses => "response.output_text.delta",
        Wire::Interactions => "\"text\":",
        Wire::ChatCompletions => "\"content\":",
    };
    let at = whole.find(marker).expect("the stream has text");
    let end = at + whole[at..].find("\n\n").expect("an event ends") + 2;
    let error = match wire.format() {
        Wire::ResponsesPlan => unreachable!("a plan's format is the Responses API's"),
        Wire::Messages => {
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n"
        }
        Wire::Responses => {
            "event: error\ndata: {\"type\":\"error\",\"code\":\"server_error\",\"message\":\"the server failed\"}\n\n"
        }
        Wire::Interactions => {
            "event: error\ndata: {\"event_type\":\"error\",\"error\":{\"code\":\"api_error\",\"message\":\"the server failed\"}}\n\n"
        }
        Wire::ChatCompletions => "data: {\"error\":{\"message\":\"the server failed\"}}\n\n",
    };
    format!("{}{error}", &whole[..end])
}

fn messages(content: Value, stop: &str) -> Value {
    json!({
        "id": "msg_contract", "type": "message", "role": "assistant",
        "model": "contract-model", "content": content, "stop_reason": stop,
        "usage": { "input_tokens": 40, "output_tokens": 4 }
    })
}

fn responses(output: Value) -> Value {
    json!({
        "id": "resp_contract", "object": "response", "status": "completed",
        "model": "contract-model", "output": output, "incomplete_details": null,
        "usage": {
            "input_tokens": 40, "input_tokens_details": { "cached_tokens": 0 },
            "output_tokens": 4, "output_tokens_details": { "reasoning_tokens": 0 },
            "total_tokens": 44
        }
    })
}

fn interaction(steps: Value, status: &str) -> Value {
    json!({
        "id": "v1_contract", "object": "interaction", "status": status,
        "model": "contract-model", "steps": steps, "service_tier": "standard",
        "usage": {
            "total_input_tokens": 40, "total_cached_tokens": 0,
            "total_output_tokens": 4, "total_thought_tokens": 0, "total_tokens": 44
        }
    })
}

fn completion(message: Value, finish: &str) -> Value {
    json!({
        "id": "chatcmpl-contract", "object": "chat.completion",
        "choices": [{ "index": 0, "message": message, "finish_reason": finish }],
        "usage": { "prompt_tokens": 40, "completion_tokens": 4, "total_tokens": 44 }
    })
}

/// The one key every loopback deployment's binding resolves to.
#[derive(Debug, Clone, Copy)]
pub struct FixedKey;

impl CredentialResolver for FixedKey {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new(KEY.to_owned()))
    }
}

/// The one account every loopback plan deployment's access is.
#[derive(Debug, Clone, Copy)]
pub struct FixedPlan;

#[async_trait::async_trait]
impl oath_inference::credential::TokenSource for FixedPlan {
    fn account(&self) -> &str {
        "contract"
    }

    async fn access(&self) -> Result<Secret, oath_inference::credential::TokenError> {
        Ok(Secret::new(KEY.to_owned()))
    }
}

/// What a deployment declares: text alone, as a probe finds it before it
/// opens it ([`oath_inference::probe::probing_constraints`]).
#[must_use]
pub fn declared() -> ModelConstraints {
    ModelConstraints {
        context_limit: 32_000,
        output_limit: 2_048,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Off],
        supports_tools: false,
        supports_structured_output: false,
        image_long_edge: None,
    }
}

/// The adapter for `wire` at `url`, over `constraints`, with `timeout` for
/// each call.
///
/// # Panics
///
/// If the transport cannot be built.
#[must_use]
pub fn adapter(
    wire: Wire,
    url: &str,
    constraints: ModelConstraints,
    timeout: Duration,
) -> Arc<dyn ProviderAdapter> {
    let transport = Arc::new(HyperTransport::new().expect("build the transport"));
    let binding = |provider: &str| {
        CredentialBinding::for_provider(CredentialBindingId::generate(), provider, provider, None)
    };
    match wire {
        Wire::Messages => Arc::new(AnthropicAdapter::new(
            AnthropicDeployment {
                model: "contract-model".into(),
                endpoint: url.into(),
                constraints,
                binding: binding("anthropic"),
                timeout,
            },
            Arc::new(FixedKey),
            transport,
        )),
        Wire::Responses => Arc::new(OpenaiAdapter::new(
            OpenaiDeployment {
                model: "contract-model".into(),
                endpoint: url.into(),
                constraints,
                binding: binding("openai"),
                timeout,
            },
            Arc::new(FixedKey),
            transport,
        )),
        Wire::ResponsesPlan => Arc::new(OpenaiAdapter::on_plan(
            OpenaiDeployment {
                model: "contract-model".into(),
                endpoint: url.into(),
                constraints,
                binding: CredentialBinding {
                    id: CredentialBindingId::generate(),
                    name: "contract-plan".into(),
                    kind: oath_inference::credential::CredentialKind::Subscription,
                    provider: "openai".into(),
                    sources: Vec::new(),
                },
                timeout,
            },
            Arc::new(FixedPlan),
            transport,
        )),
        Wire::Interactions => Arc::new(GoogleAdapter::new(
            GoogleDeployment {
                model: "contract-model".into(),
                endpoint: url.into(),
                constraints,
                binding: binding("google"),
                timeout,
            },
            Arc::new(FixedKey),
            transport,
        )),
        Wire::ChatCompletions => Arc::new(CompatibleAdapter::new(
            CompatibleDeployment {
                model: "contract-model".into(),
                endpoint: url.into(),
                constraints,
                binding: Some(binding("local")),
                timeout,
                reach: Reach::Anywhere,
                request: serde_json::Map::new(),
            },
            Arc::new(FixedKey),
            transport,
        )),
    }
}

/// The Messages API's adapter at `url` with every capability open and no key:
/// its access from a token source, sent as a bearer.
///
/// # Panics
///
/// If the transport cannot be built.
#[must_use]
pub fn messages_with_no_key(url: &str) -> Arc<dyn ProviderAdapter> {
    Arc::new(AnthropicAdapter::on_tokens(
        AnthropicDeployment {
            model: "contract-model".into(),
            endpoint: url.into(),
            constraints: oath_inference::probe::probing_constraints(
                &declared(),
                ProviderKind::Anthropic,
            ),
            binding: CredentialBinding {
                id: CredentialBindingId::generate(),
                name: "contract-workload".into(),
                kind: oath_inference::credential::CredentialKind::CloudIdentity,
                provider: "anthropic".into(),
                sources: Vec::new(),
            },
            timeout: Duration::from_secs(10),
        },
        Arc::new(FixedPlan),
        Arc::new(HyperTransport::new().expect("build the transport")),
    ))
}

/// The adapter for `wire` at `url` with every capability open and its
/// streams held to `bounds`, small enough that a test waits out no real
/// minute.
///
/// # Panics
///
/// If the transport cannot be built.
#[must_use]
pub fn bounded(
    wire: Wire,
    url: &str,
    bounds: oath_inference::sse::StreamBounds,
) -> Arc<dyn ProviderAdapter> {
    let transport = Arc::new(HyperTransport::new().expect("build the transport"));
    let constraints = oath_inference::probe::probing_constraints(&declared(), wire.provider());
    let binding = |provider: &str| {
        CredentialBinding::for_provider(CredentialBindingId::generate(), provider, provider, None)
    };
    let timeout = Duration::from_secs(30);
    match wire {
        Wire::Messages => Arc::new(
            AnthropicAdapter::new(
                AnthropicDeployment {
                    model: "contract-model".into(),
                    endpoint: url.into(),
                    constraints,
                    binding: binding("anthropic"),
                    timeout,
                },
                Arc::new(FixedKey),
                transport,
            )
            .with_stream_bounds(bounds),
        ),
        Wire::Responses | Wire::ResponsesPlan => Arc::new(
            OpenaiAdapter::new(
                OpenaiDeployment {
                    model: "contract-model".into(),
                    endpoint: url.into(),
                    constraints,
                    binding: binding("openai"),
                    timeout,
                },
                Arc::new(FixedKey),
                transport,
            )
            .with_stream_bounds(bounds),
        ),
        Wire::Interactions => Arc::new(
            GoogleAdapter::new(
                GoogleDeployment {
                    model: "contract-model".into(),
                    endpoint: url.into(),
                    constraints,
                    binding: binding("google"),
                    timeout,
                },
                Arc::new(FixedKey),
                transport,
            )
            .with_stream_bounds(bounds),
        ),
        Wire::ChatCompletions => Arc::new(
            CompatibleAdapter::new(
                CompatibleDeployment {
                    model: "contract-model".into(),
                    endpoint: url.into(),
                    constraints,
                    binding: Some(binding("local")),
                    timeout,
                    reach: Reach::Anywhere,
                    request: serde_json::Map::new(),
                },
                Arc::new(FixedKey),
                transport,
            )
            .with_stream_bounds(bounds),
        ),
    }
}

/// The adapter for `wire` at `url` as a probe builds it: opened to
/// everything the suite asks.
#[must_use]
pub fn probing(wire: Wire, url: &str) -> Arc<dyn ProviderAdapter> {
    adapter(
        wire,
        url,
        oath_inference::probe::probing_constraints(&declared(), wire.provider()),
        Duration::from_secs(10),
    )
}
