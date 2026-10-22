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
    /// The Chat Completions wire format a compatible server speaks.
    ChatCompletions,
}

impl Wire {
    /// Every wire format.
    pub const ALL: [Self; 3] = [Self::Messages, Self::Responses, Self::ChatCompletions];

    /// The provider kind whose adapter speaks it.
    #[must_use]
    pub const fn provider(self) -> ProviderKind {
        match self {
            Self::Messages => ProviderKind::Anthropic,
            Self::Responses => ProviderKind::Openai,
            Self::ChatCompletions => ProviderKind::OpenaiCompatible,
        }
    }

    const fn path(self) -> &'static str {
        match self {
            Self::Messages => "/v1/messages",
            Self::Responses => "/v1/responses",
            Self::ChatCompletions => "/v1/chat/completions",
        }
    }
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
}

/// A request a server received.
#[derive(Debug, Clone)]
pub struct Received {
    /// Its body.
    pub body: Value,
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
        Self::serve(wire, Behaviour::Capable, Some(body)).await
    }

    async fn serve(wire: Wire, behaviour: Behaviour, fixed: Option<Value>) -> Self {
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
                    let Some(body) = read_request(&mut socket).await else {
                        return;
                    };
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(Received { body: body.clone() });
                    let (status, reply) = match behaviour {
                        _ if fixed.is_some() => (200, fixed.unwrap_or_default()),
                        Behaviour::Hanging => return,
                        Behaviour::Slow(delay) => {
                            tokio::time::sleep(delay).await;
                            (200, answer(wire, &body))
                        }
                        Behaviour::Failing(status) => (status, json!({})),
                        Behaviour::Capable => (200, answer(wire, &body)),
                        Behaviour::TextOnly => match unknown_parameter(wire, &body) {
                            Some(parameter) => (
                                400,
                                json!({ "error": { "message": format!("unknown parameter: {parameter}") } }),
                            ),
                            None => (200, answer(wire, &body)),
                        },
                    };
                    let payload = reply.to_string();
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nrequest-id: req_contract\r\n\
                         x-request-id: req_contract\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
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

async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<Value> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head_end, length) = loop {
        let n = socket.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).to_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (end + 4, length);
        }
    };
    while buffer.len() < head_end + length {
        let n = socket.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    Some(serde_json::from_slice(&buffer[head_end..]).unwrap_or(Value::Null))
}

/// The parameter a text-only server does not know, if `body` sends one.
fn unknown_parameter(wire: Wire, body: &Value) -> Option<&'static str> {
    let has = |key: &str| body.get(key).is_some_and(|v| !v.is_null());
    match wire {
        Wire::Messages => {
            if has("tools") {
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
            if has("tools") {
                Some("tools")
            } else if body.pointer("/text/format").is_some() {
                Some("text.format")
            } else if has("reasoning") {
                Some("reasoning")
            } else {
                None
            }
        }
        Wire::ChatCompletions => ["tools", "response_format", "reasoning_effort"]
            .into_iter()
            .find(|key| has(key)),
    }
}

/// What a capable deployment answers `body` with, in `wire`'s format.
fn answer(wire: Wire, body: &Value) -> Value {
    let text = body.to_string();
    let schema = match wire {
        Wire::Messages => body.pointer("/output_config/format").is_some(),
        Wire::Responses => body.pointer("/text/format").is_some(),
        Wire::ChatCompletions => body.get("response_format").is_some(),
    };
    let tools = body.get("tools").is_some_and(|t| !t.is_null());
    let reply = if schema {
        Reply::Text(json!({ "word": "oath", "count": 3 }).to_string())
    } else if tools && text.contains("Call the tool contract_echo") {
        Reply::Call("contract_echo", json!({ "text": "oath" }))
    } else if tools && text.contains("Call the tool contract_sum") {
        Reply::Call("contract_sum", json!({ "a": 2, "b": 3 }))
    } else if text.contains("the code word is lantern") {
        Reply::Text("lantern".to_owned())
    } else {
        Reply::Text("READY".to_owned())
    };
    reply.in_wire(wire)
}

enum Reply {
    Text(String),
    Call(&'static str, Value),
}

impl Reply {
    fn in_wire(self, wire: Wire) -> Value {
        match (wire, self) {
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
        Wire::ChatCompletions => Arc::new(CompatibleAdapter::new(
            CompatibleDeployment {
                model: "contract-model".into(),
                endpoint: url.into(),
                constraints,
                binding: Some(binding("local")),
                timeout,
                reach: Reach::Anywhere,
            },
            Arc::new(FixedKey),
            transport,
        )),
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
