//! A server of the Responses API that keeps connections, as OpenAI's says it does: it remembers
//! the last answer it gave on each, takes what is new after it, and refuses the rest as OpenAI's
//! does: an answer it does not hold, and an output for a call it does not know. Before it answers
//! or refuses it says something of itself, as a ChatGPT plan's does.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

/// What it does with one call.
#[derive(Debug, Clone)]
pub(crate) enum Does {
    /// Answer with these items.
    Answers(Vec<Value>),
    /// Refuse it, with this status and code.
    Refuses(u16, &'static str),
    /// Begin to answer, and then fail with this status and code.
    Fails(u16, &'static str),
    /// End the connection, or give a request no answer, having taken the call.
    HangsUp,
    /// End the connection part way through an answer that says this.
    BreaksOff(&'static str),
    /// Forget what it had answered on the connection, and then do so.
    Forgets(Vec<Value>),
}

/// One call it was sent.
#[derive(Debug, Clone)]
pub(crate) struct Heard {
    /// Which connection it came over, counted from 1; none for one that came as a request.
    pub(crate) over: Option<usize>,
    pub(crate) body: Value,
}

pub(crate) struct Speaking {
    pub(crate) url: String,
    heard: Arc<Mutex<Vec<Heard>>>,
    open: Arc<Mutex<HashSet<usize>>>,
}

impl Speaking {
    /// One that does each of `script` in turn, whichever way a call comes; `connects` whether
    /// it takes connections at all.
    pub(crate) async fn start(script: Vec<Does>, connects: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
        let script = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
        let (heard, open) = (Arc::default(), Arc::default());
        let one = Session {
            script,
            heard: Arc::clone(&heard),
            open: Arc::clone(&open),
            answers: Arc::default(),
        };
        tokio::spawn(async move {
            let mut connections = 0;
            while let Ok((mut socket, _)) = listener.accept().await {
                let (head, body) = read(&mut socket).await;
                if !head.to_lowercase().contains("upgrade: websocket") {
                    tokio::spawn(one.clone().requested(socket, body));
                } else if connects {
                    connections += 1;
                    tokio::spawn(one.clone().connected(socket, head, connections));
                } else {
                    let _ = socket
                        .write_all(b"HTTP/1.1 426 Upgrade Required\r\ncontent-length: 0\r\n\r\n")
                        .await;
                }
            }
        });
        Self { url, heard, open }
    }

    /// Every call, in order.
    pub(crate) fn heard(&self) -> Vec<Heard> {
        self.heard.lock().unwrap().clone()
    }

    /// Wait until no connection is open.
    pub(crate) async fn is_left(&self) {
        while !self.open.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}

/// A call, as an answer's item.
pub(crate) fn calls(call_id: &str, name: &str, arguments: &Value) -> Value {
    json!({ "type": "function_call", "id": format!("fc_{call_id}"), "call_id": call_id,
            "name": name, "arguments": arguments.to_string(), "status": "completed" })
}

/// Words, as an answer's item.
pub(crate) fn says(text: &str) -> Value {
    json!({ "type": "message", "id": "msg", "role": "assistant", "status": "completed",
            "content": [{ "type": "output_text", "text": text, "annotations": [] }] })
}

/// The head and the body of a request.
async fn read(socket: &mut TcpStream) -> (String, Value) {
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        match socket.read_u8().await {
            Ok(byte) => raw.push(byte),
            Err(_) => return (String::new(), Value::Null),
        }
    }
    let head = String::from_utf8(raw).unwrap();
    let length = head
        .to_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("content-length: ")?.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    let _ = socket.read_exact(&mut body).await;
    (head, serde_json::from_slice(&body).unwrap_or_default())
}

#[derive(Clone)]
struct Session {
    script: Arc<Mutex<std::collections::VecDeque<Does>>>,
    heard: Arc<Mutex<Vec<Heard>>>,
    open: Arc<Mutex<HashSet<usize>>>,
    answers: Arc<Mutex<usize>>,
}

/// An answer's events, and its id.
fn events(id: &str, items: &[Value]) -> Vec<Value> {
    let mut events = vec![json!({ "type": "response.created",
                                  "response": { "id": id, "status": "in_progress" } })];
    for (at, item) in items.iter().enumerate() {
        events.push(
            json!({ "type": "response.output_item.added", "output_index": at,
                            "item": item }),
        );
        if item["type"] == "message" {
            events.push(
                json!({ "type": "response.output_text.delta", "output_index": at,
                                "content_index": 0, "delta": item["content"][0]["text"] }),
            );
        }
        events.push(
            json!({ "type": "response.output_item.done", "output_index": at,
                            "item": item }),
        );
    }
    events.push(json!({ "type": "response.completed", "response": {
        "id": id, "object": "response", "status": "completed", "output": items,
        "image": { "context_compression": "enabled" },
        "usage": { "input_tokens": 10, "input_tokens_details": { "cached_tokens": 0 },
                   "output_tokens": 1 } } }));
    events
}

impl Session {
    fn next(&self, over: Option<usize>, body: &Value) -> Does {
        self.heard.lock().unwrap().push(Heard {
            over,
            body: body.clone(),
        });
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Does::Refuses(500, "the_script_is_over"))
    }

    fn id(&self) -> String {
        let mut answers = self.answers.lock().unwrap();
        *answers += 1;
        format!("resp_{answers}")
    }

    async fn requested(self, mut socket: TcpStream, body: Value) {
        let (status, kind, text) = match self.next(None, &body) {
            Does::Answers(items) | Does::Forgets(items) => (
                200,
                "text/event-stream",
                events(&self.id(), &items)
                    .iter()
                    .map(|event| format!("data: {event}\n\n"))
                    .collect::<String>(),
            ),
            Does::Refuses(status, code) => (
                status,
                "application/json",
                json!({ "error": { "code": code, "message": code } }).to_string(),
            ),
            Does::HangsUp | Does::BreaksOff(_) | Does::Fails(..) => return,
        };
        let head = format!(
            "HTTP/1.1 {status} Said\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n",
            text.len()
        );
        let _ = socket.write_all(head.as_bytes()).await;
        let _ = socket.write_all(text.as_bytes()).await;
    }

    async fn connected(self, mut socket: TcpStream, head: String, at: usize) {
        let key = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(": ")?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then_some(value)
            })
            .unwrap();
        let accept = ring::digest::digest(
            &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
        );
        let agreed = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\r\n",
            base64::engine::general_purpose::STANDARD.encode(accept)
        );
        socket.write_all(agreed.as_bytes()).await.unwrap();
        self.open.lock().unwrap().insert(at);
        let mut frames = WebSocketStream::from_raw_socket(socket, Role::Server, None).await;
        self.speak(&mut frames, at).await;
        drop(frames);
        self.open.lock().unwrap().remove(&at);
    }

    async fn speak(&self, frames: &mut WebSocketStream<TcpStream>, at: usize) {
        // The one answer it remembers, and the calls it knows with it.
        let mut held: Option<String> = None;
        let mut known: HashSet<String> = HashSet::new();
        while let Some(Ok(message)) = frames.next().await {
            let Ok(text) = message.to_text() else {
                continue;
            };
            if !message.is_text() {
                continue;
            }
            let body: Value = serde_json::from_str(text).unwrap();
            assert_eq!(body["type"], "response.create", "{body}");
            let does = {
                // One it refuses by itself takes nothing of the script.
                let forgets = matches!(self.script.lock().unwrap().front(), Some(Does::Forgets(_)));
                if forgets {
                    held = None;
                }
                let continued = body["previous_response_id"].as_str();
                if continued.is_none() {
                    known.clear();
                }
                let refused = if continued.is_some() && continued != held.as_deref() {
                    Some("previous_response_not_found")
                } else {
                    let items = body["input"].as_array().unwrap();
                    for item in items {
                        if item["type"] == "function_call" {
                            known.insert(item["call_id"].as_str().unwrap().to_owned());
                        }
                    }
                    items
                        .iter()
                        .any(|item| {
                            item["type"] == "function_call_output"
                                && !known.contains(item["call_id"].as_str().unwrap())
                        })
                        .then_some("no_tool_call_found")
                };
                match refused {
                    Some(code) => {
                        self.heard.lock().unwrap().push(Heard {
                            over: Some(at),
                            body: body.clone(),
                        });
                        Does::Refuses(400, code)
                    }
                    None => self.next(Some(at), &body),
                }
            };
            let sent = match does {
                Does::Answers(items) | Does::Forgets(items) => {
                    let id = self.id();
                    for item in &items {
                        if let Some(call) = item["call_id"].as_str() {
                            known.insert(call.to_owned());
                        }
                    }
                    held = Some(id.clone());
                    events(&id, &items)
                }
                Does::Refuses(status, code) => {
                    held = None;
                    vec![json!({ "type": "error", "status": status,
                                 "error": { "code": code, "message": code } })]
                }
                Does::Fails(status, code) => {
                    held = None;
                    let mut all = events("resp_failed", &[]);
                    all.truncate(1);
                    all.push(json!({ "type": "error", "status": status,
                                     "error": { "code": code, "message": "it cannot go on" } }));
                    all
                }
                Does::HangsUp => return,
                Does::BreaksOff(text) => {
                    let mut all = events("resp_lost", &[says(text)]);
                    all.truncate(3);
                    for event in all {
                        let _ = frames.send(Message::text(event.to_string())).await;
                    }
                    return;
                }
            };
            // What a ChatGPT plan's says of itself, before an answer and before a refusal.
            let first = json!({ "type": "codex.response.metadata", "headers": {} });
            for event in std::iter::once(first).chain(sent) {
                if frames.send(Message::text(event.to_string())).await.is_err() {
                    return;
                }
            }
        }
    }
}
