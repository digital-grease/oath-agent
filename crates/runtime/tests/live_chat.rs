//! A Chat Completions server on a loopback port that answers a scripted
//! model's turns, for a test that must see what the host sends a model
//! through a live adapter, rendered by the split every adapter shares. The
//! scripted model is given the context as compiled, which keeps what was
//! received; a live adapter is sent what a model reads.
//!
//! Each request's body is kept, and each is answered with the next of the
//! turns in the scripted model's form, a call under the name the adapter
//! renders it as; past the last, with a plain answer.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A server, and every body it was sent.
pub(crate) struct Chat {
    /// Its endpoint, which a deployment names.
    pub(crate) url: String,
    bodies: Arc<Mutex<Vec<String>>>,
}

impl Chat {
    /// Every request's body, in order, as sent.
    pub(crate) fn bodies(&self) -> Vec<String> {
        self.bodies.lock().unwrap().clone()
    }

    /// `models.toml`'s text declaring one deployment at this server, on
    /// this machine and naming no credential, as a person's compatible
    /// server is declared.
    pub(crate) fn models(&self) -> String {
        format!(
            "schema_version = 1\n[models.box]\nfamily = \"box\"\nversion = \"1\"\n\
             context_limit = 128000\noutput_limit = 4096\ntools = true\n\
             [deployments.box]\nmodel = \"box\"\nprovider = \"openai_compatible\"\n\
             provider_model = \"box\"\nendpoint = \"{}\"\nlocal_network = true\n",
            self.url
        )
    }

    /// Declare this server in `config`, the person's configuration
    /// directory.
    pub(crate) fn declare(&self, config: &Path) {
        std::fs::create_dir_all(config).unwrap();
        std::fs::write(config.join("models.toml"), self.models()).unwrap();
    }
}

/// A server answering `turns`, scripted-model turns of `RESPOND`, in order.
pub(crate) async fn serve(turns: &[Value]) -> Chat {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&bodies);
    let turns = Arc::new(Mutex::new(turns.iter().cloned().collect::<VecDeque<_>>()));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let turns = Arc::clone(&turns);
            tokio::spawn(async move {
                let Some(body) = read_body(&mut socket).await else {
                    return;
                };
                let next = turns.lock().unwrap().pop_front();
                log.lock().unwrap().push(body);
                let answer = answer(next.as_ref()).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Chat { url, bodies }
}

/// A request's body, once its headers say all of it arrived.
async fn read_body(socket: &mut tokio::net::TcpStream) -> Option<String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&raw[..end]).to_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:").map(str::trim))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        if raw.len() >= end + 4 + length {
            return Some(String::from_utf8_lossy(&raw[end + 4..end + 4 + length]).into_owned());
        }
    }
}

/// The Chat Completions answer of a scripted turn, its calls under the
/// names the adapter renders tools as; a plain answer past the script.
fn answer(turn: Option<&Value>) -> Value {
    let items = turn
        .and_then(|turn| turn["items"].as_array().cloned())
        .unwrap_or_else(|| vec![json!({ "kind": "ASSISTANT_TEXT", "text": "done" })]);
    let mut content = String::new();
    let mut calls = Vec::new();
    for (index, item) in items.iter().enumerate() {
        match item["kind"].as_str() {
            Some("TOOL_CALL") => calls.push(json!({
                "id": format!("call_{index}"),
                "type": "function",
                "function": {
                    "name": rendered(item["name"].as_str().unwrap_or_default()),
                    "arguments": item["arguments"],
                }
            })),
            _ => content.push_str(item["text"].as_str().unwrap_or_default()),
        }
    }
    let mut message = json!({ "role": "assistant", "content": content });
    if !calls.is_empty() {
        message["tool_calls"] = Value::Array(calls);
    }
    json!({
        "id": "chatcmpl-live",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": if message.get("tool_calls").is_some() { "tool_calls" } else { "stop" },
        }]
    })
}

/// A catalogue's tool name as the adapters render it.
fn rendered(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Whether any body sent holds a character no person can see, as the
/// adapter sent it: a JSON body, read back as its text.
pub(crate) fn holds_hidden(body: &str) -> bool {
    let decoded = serde_json::from_str::<Value>(body).map_or_else(
        |_| body.to_owned(),
        |v| {
            let mut texts = String::new();
            collect(&v, &mut texts);
            texts
        },
    );
    decoded.chars().any(oath_core::text::is_stripped)
        || body.chars().any(oath_core::text::is_stripped)
}

/// A body's text as the model reads it: every string in it, decoded, one to
/// a line, so a test finds the words a fragment rendered rather than their
/// JSON escape.
pub(crate) fn sent_text(body: &str) -> String {
    let mut texts = String::new();
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        collect(&value, &mut texts);
    }
    texts
}

fn collect(value: &Value, out: &mut String) {
    match value {
        Value::String(text) => {
            out.push_str(text);
            out.push('\n');
        }
        Value::Array(items) => items.iter().for_each(|v| collect(v, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            out.push_str(k);
            out.push('\n');
            collect(v, out);
        }),
        _ => {}
    }
}
