//! Loopback providers for a first run: an Anthropic Messages API, an OpenAI Responses
//! API and an OpenAI-compatible server, each listing its models at `/v1/models`,
//! answering every call `READY` (streamed when asked, as its wire streams) but the
//! probe's request to call `contract_echo`, which it calls, and refusing one that
//! does not carry the key it was given. A test service only, in a thread of the
//! test's own, kept apart from the contract suite's servers, which this crate does
//! not depend on.

// Shared by the test files that each use part of it.
#![allow(
    dead_code,
    reason = "each test file uses a different part of this module"
)]

use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// A wire a stub speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wire {
    /// The Anthropic Messages API.
    Messages,
    /// OpenAI's Responses API.
    Responses,
    /// Google's Interactions API.
    Interactions,
    /// Chat Completions, as a compatible server speaks it.
    ChatCompletions,
}

/// One request a stub received.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    /// Its method and path.
    pub(crate) line: String,
    /// Its headers, lowercase names.
    pub(crate) headers: Vec<(String, String)>,
    /// Its body.
    pub(crate) body: String,
}

/// A loopback provider.
#[derive(Debug, Clone)]
pub(crate) struct Stub {
    /// Its base, `http://127.0.0.1:<port>`.
    pub(crate) base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Stub {
    /// A stub speaking `wire`, listing `models` (the `data` of its listing),
    /// and, with `key`, refusing a request that does not carry it; `props`
    /// answers llama.cpp's `/props` where given, or, an object keyed by paths, each of
    /// those.
    pub(crate) fn start(
        wire: Wire,
        models: Value,
        key: Option<&str>,
        props: Option<Value>,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let key = key.map(str::to_owned);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let log = Arc::clone(&log);
                let models = models.clone();
                let key = key.clone();
                let props = props.clone();
                std::thread::spawn(move || {
                    serve(stream, wire, &models, key.as_deref(), props.as_ref(), &log)
                });
            }
        });
        Self { base, seen }
    }

    /// Where a deployment of it calls.
    pub(crate) fn endpoint(&self, wire: Wire) -> String {
        let path = match wire {
            Wire::Messages => "/v1/messages",
            Wire::Responses => "/v1/responses",
            Wire::Interactions => "/v1beta/interactions",
            Wire::ChatCompletions => "/v1/chat/completions",
        };
        format!("{}{path}", self.base)
    }

    /// What it received, in order.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn serve(
    mut stream: std::net::TcpStream,
    wire: Wire,
    models: &Value,
    key: Option<&str>,
    props: Option<&Value>,
    log: &Mutex<Vec<Seen>>,
) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];
    let (head, body) = loop {
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buffer).into_owned();
        if let Some(split) = text.find("\r\n\r\n") {
            let length: usize = text[..split]
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap_or(0))
                })
                .unwrap_or(0);
            if buffer.len() >= split + 4 + length {
                break (
                    text[..split].to_owned(),
                    String::from_utf8_lossy(&buffer[split + 4..split + 4 + length]).into_owned(),
                );
            }
        }
    };
    let mut lines = head.lines();
    let line = lines.next().unwrap_or("").to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    log.lock().unwrap().push(Seen {
        line: line.clone(),
        headers: headers.clone(),
        body: body.clone(),
    });
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let carried = match key {
        None => true,
        Some(key) => {
            header("x-api-key") == Some(key)
                || header("x-goog-api-key") == Some(key)
                || header("authorization") == Some(format!("Bearer {key}").as_str())
        }
    };
    let path = line.split_whitespace().nth(1).unwrap_or("");
    let (status, kind, payload) = if !carried {
        (
            401,
            "application/json",
            json!({"error": {"type": "authentication_error", "message": "invalid x-api-key"}})
                .to_string(),
        )
    } else if line.starts_with("GET")
        && path
            .split('?')
            .next()
            .is_some_and(|p| p.ends_with("/models"))
    {
        (
            200,
            "application/json",
            json!({ "data": models, "models": models, "object": "list" }).to_string(),
        )
    } else if let Some(page) = props.and_then(|pages| pages.get(path)) {
        (200, "application/json", page.to_string())
    } else if line.starts_with("GET") && path == "/props" && props.is_some() {
        (
            200,
            "application/json",
            props.map(Value::to_string).unwrap_or_default(),
        )
    } else if line.starts_with("POST") {
        let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let calls = request.get("tools").is_some_and(|t| !t.is_null())
            && body.contains("Call the tool contract_echo");
        // Google's API is always asked for a stream, and one asked for a call may
        // answer whole.
        if request["stream"] == true && !(calls && wire == Wire::Interactions) {
            (200, "text/event-stream", streamed(wire))
        } else if request.get("tools").is_some_and(|t| !t.is_null())
            && body.contains("Call the tool contract_echo")
        {
            // The probe's one tool check a finding rests on: called as asked.
            (200, "application/json", called(wire).to_string())
        } else {
            (200, "application/json", whole(wire).to_string())
        }
    } else {
        (
            404,
            "application/json",
            json!({"error": {"message": "not found"}}).to_string(),
        )
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\
         request-id: req_stub\r\nx-request-id: req_stub\r\nconnection: close\r\n\r\n{payload}",
        payload.len()
    );
}

/// The answer, whole.
fn whole(wire: Wire) -> Value {
    match wire {
        Wire::Messages => json!({
            "id": "msg_stub", "type": "message", "role": "assistant", "model": "stub",
            "content": [{ "type": "text", "text": "READY" }], "stop_reason": "end_turn",
            "usage": { "input_tokens": 40, "output_tokens": 4 }
        }),
        Wire::Responses => json!({
            "id": "resp_stub", "object": "response", "status": "completed", "model": "stub",
            "output": [{ "type": "message", "id": "msg_stub", "role": "assistant", "status": "completed",
                         "content": [{ "type": "output_text", "text": "READY", "annotations": [] }] }],
            "incomplete_details": null,
            "usage": { "input_tokens": 40, "input_tokens_details": { "cached_tokens": 0 },
                       "output_tokens": 4, "output_tokens_details": { "reasoning_tokens": 0 },
                       "total_tokens": 44 }
        }),
        Wire::Interactions => json!({
            "id": "v1_stub", "status": "completed", "model": "stub", "service_tier": "standard",
            "steps": [{ "type": "model_output", "content": [{ "type": "text", "text": "READY" }] }],
            "usage": { "total_input_tokens": 40, "total_cached_tokens": 0, "total_output_tokens": 4,
                       "total_thought_tokens": 0, "total_tokens": 44 }
        }),
        Wire::ChatCompletions => json!({
            "id": "chatcmpl-stub", "object": "chat.completion",
            "choices": [{ "index": 0, "message": { "role": "assistant", "content": "READY" }, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 40, "completion_tokens": 4, "total_tokens": 44 }
        }),
    }
}

/// A call of `contract_echo` with `{"text": "oath"}`, whole.
fn called(wire: Wire) -> Value {
    let arguments = json!({ "text": "oath" });
    match wire {
        Wire::Messages => json!({
            "id": "msg_stub", "type": "message", "role": "assistant", "model": "stub",
            "content": [{ "type": "tool_use", "id": "toolu_stub", "name": "contract_echo", "input": arguments }],
            "stop_reason": "tool_use", "usage": { "input_tokens": 40, "output_tokens": 4 }
        }),
        Wire::Responses => json!({
            "id": "resp_stub", "object": "response", "status": "completed", "model": "stub",
            "output": [{ "type": "function_call", "id": "fc_stub", "call_id": "call_stub",
                         "name": "contract_echo", "arguments": arguments.to_string(), "status": "completed" }],
            "incomplete_details": null,
            "usage": { "input_tokens": 40, "input_tokens_details": { "cached_tokens": 0 },
                       "output_tokens": 4, "output_tokens_details": { "reasoning_tokens": 0 },
                       "total_tokens": 44 }
        }),
        Wire::Interactions => json!({
            "id": "v1_stub", "status": "requires_action", "model": "stub", "service_tier": "standard",
            "steps": [{ "type": "function_call", "id": "call_stub", "name": "contract_echo",
                        "arguments": arguments }],
            "usage": { "total_input_tokens": 40, "total_cached_tokens": 0, "total_output_tokens": 4,
                       "total_thought_tokens": 0, "total_tokens": 44 }
        }),
        Wire::ChatCompletions => json!({
            "id": "chatcmpl-stub", "object": "chat.completion",
            "choices": [{ "index": 0, "finish_reason": "tool_calls", "message": { "role": "assistant", "content": null,
                "tool_calls": [{ "id": "call_stub", "type": "function",
                                 "function": { "name": "contract_echo", "arguments": arguments.to_string() } }] } }],
            "usage": { "prompt_tokens": 40, "completion_tokens": 4, "total_tokens": 44 }
        }),
    }
}

/// The answer as its wire streams it.
fn streamed(wire: Wire) -> String {
    let mut out = String::new();
    let mut event = |name: Option<&str>, data: Value| {
        if let Some(name) = name {
            out.push_str(&format!("event: {name}\n"));
        }
        out.push_str(&format!("data: {data}\n\n"));
    };
    match wire {
        Wire::Messages => {
            event(
                Some("message_start"),
                json!({ "type": "message_start", "message": { "id": "msg_stub", "type": "message", "role": "assistant", "content": [], "usage": { "input_tokens": 40, "output_tokens": 1 } } }),
            );
            event(
                Some("content_block_start"),
                json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" } }),
            );
            event(
                Some("content_block_delta"),
                json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "READY" } }),
            );
            event(
                Some("content_block_stop"),
                json!({ "type": "content_block_stop", "index": 0 }),
            );
            event(
                Some("message_delta"),
                json!({ "type": "message_delta", "delta": { "stop_reason": "end_turn" }, "usage": { "output_tokens": 4 } }),
            );
            event(Some("message_stop"), json!({ "type": "message_stop" }));
        }
        Wire::Responses => {
            let reply = whole(wire);
            let item = reply["output"][0].clone();
            event(
                Some("response.created"),
                json!({ "type": "response.created", "response": { "id": "resp_stub", "status": "in_progress" } }),
            );
            event(
                Some("response.output_item.added"),
                json!({ "type": "response.output_item.added", "output_index": 0, "item": { "type": "message", "id": "msg_stub" } }),
            );
            event(
                Some("response.output_text.delta"),
                json!({ "type": "response.output_text.delta", "output_index": 0, "item_id": "msg_stub", "content_index": 0, "delta": "READY" }),
            );
            event(
                Some("response.output_item.done"),
                json!({ "type": "response.output_item.done", "output_index": 0, "item": item }),
            );
            event(
                Some("response.completed"),
                json!({ "type": "response.completed", "response": reply }),
            );
        }
        Wire::Interactions => {
            for (name, mut data) in [
                (
                    "step.start",
                    json!({ "index": 0, "step": { "type": "model_output" } }),
                ),
                (
                    "step.delta",
                    json!({ "index": 0, "delta": { "type": "text", "text": "READY" } }),
                ),
                ("step.stop", json!({ "index": 0 })),
                (
                    "interaction.completed",
                    json!({ "interaction": whole(wire) }),
                ),
            ] {
                data["event_type"] = json!(name);
                event(Some(name), data);
            }
            out.push_str("event: done\ndata: [DONE]\n\n");
        }
        Wire::ChatCompletions => {
            event(
                None,
                json!({ "id": "chatcmpl-stub", "choices": [{ "index": 0, "delta": { "role": "assistant" }, "finish_reason": null }] }),
            );
            event(
                None,
                json!({ "id": "chatcmpl-stub", "choices": [{ "index": 0, "delta": { "content": "READY" }, "finish_reason": null }] }),
            );
            event(
                None,
                json!({ "id": "chatcmpl-stub", "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }] }),
            );
            out.push_str("data: [DONE]\n\n");
        }
    }
    out
}
