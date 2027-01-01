//! JSON-RPC 2.0 as ACP carries it: one message a line on the editor's
//! standard streams, with requests both ways on the one connection.
//!
//! The editor sends requests the adapter answers and notifications it
//! heeds; the adapter sends notifications, and one request,
//! `session/request_permission`, whose answer comes back as a response on
//! the same input. Request identities are independent in each direction.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// The longest line read from the editor, in bytes.
///
/// **Provisional.** ACP fixes no bound. A prompt carries the files the
/// editor attaches, in base64, so a line can be as large as the largest file
/// a person may give and their words beside it; one past that is an editor
/// gone wrong, which must not be able to make the adapter hold whatever it
/// sends.
pub(crate) const MAX_LINE_BYTES: usize =
    (oath_core::look::MAX_FILE_BYTES as usize).div_ceil(3) * 4 + 8 * 1024 * 1024;

/// How many lines may wait to be written before a writer waits.
///
/// **Provisional.** Enough for a burst of updates while the editor reads;
/// an editor that stops reading slows the adapter rather than growing it.
const OUTBOUND_LINES: usize = 256;

/// The JSON-RPC error codes ACP names.
pub(crate) mod code {
    /// The line was not JSON.
    pub(crate) const PARSE_ERROR: i64 = -32700;
    /// The message was not a request, notification or response.
    pub(crate) const INVALID_REQUEST: i64 = -32600;
    /// No such method, or one this adapter does not offer.
    pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
    /// The parameters were not what the method takes.
    pub(crate) const INVALID_PARAMS: i64 = -32602;
    /// Something went wrong on this side.
    pub(crate) const INTERNAL_ERROR: i64 = -32603;
    /// What the request names does not exist.
    pub(crate) const RESOURCE_NOT_FOUND: i64 = -32002;
    /// Somebody has to sign in first.
    pub(crate) const AUTH_REQUIRED: i64 = -32000;
    /// The request was cancelled, by the editor or for what it was part of.
    pub(crate) const REQUEST_CANCELLED: i64 = -32800;
}

/// A JSON-RPC error, as sent or received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpcError {
    /// Its code.
    pub(crate) code: i64,
    /// A short sentence saying what went wrong.
    pub(crate) message: String,
    /// What the error carries besides, JSON-RPC's `data`: for a failed
    /// turn, its outcome and the attempts its chain made.
    pub(crate) data: Option<Value>,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// The same error, carrying `data`.
    #[must_use]
    pub(crate) fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub(crate) fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_PARAMS, message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::new(code::INTERNAL_ERROR, message)
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(code::RESOURCE_NOT_FOUND, message)
    }

    pub(crate) fn cancelled(message: impl Into<String>) -> Self {
        Self::new(code::REQUEST_CANCELLED, message)
    }

    fn to_value(&self) -> Value {
        let mut value = json!({ "code": self.code, "message": self.message });
        if let Some(data) = &self.data {
            value["data"] = data.clone();
        }
        value
    }
}

/// One message from the editor.
#[derive(Debug)]
pub(crate) enum Message {
    /// A request, to be answered once with its `id`.
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    /// A notification, never answered.
    Notification { method: String, params: Value },
    /// The answer to a request this side sent.
    Response {
        id: Value,
        outcome: Result<Value, RpcError>,
    },
    /// Something that is none of those, answered with an error.
    Invalid { id: Value, error: RpcError },
}

/// Read one message from `line`.
pub(crate) fn parse(line: &[u8]) -> Message {
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return Message::Invalid {
            id: Value::Null,
            error: RpcError::new(code::PARSE_ERROR, "the line is not JSON"),
        };
    };
    let Value::Object(mut object) = value else {
        // A batch included: ACP's first version sends none.
        return Message::Invalid {
            id: Value::Null,
            error: RpcError::new(code::INVALID_REQUEST, "a message is one JSON object"),
        };
    };
    let id = object.remove("id");
    let id_ok = |id: &Value| matches!(id, Value::Null | Value::Number(_) | Value::String(_));
    if let Some(method) = object.get("method").and_then(Value::as_str) {
        let method = method.to_owned();
        let params = object.remove("params").unwrap_or(Value::Null);
        return match id {
            Some(id) if id_ok(&id) => Message::Request { id, method, params },
            Some(_) => Message::Invalid {
                id: Value::Null,
                error: RpcError::new(
                    code::INVALID_REQUEST,
                    "a request's id is a number or string",
                ),
            },
            None => Message::Notification { method, params },
        };
    }
    match id {
        Some(id) if object.contains_key("result") || object.contains_key("error") => {
            let outcome = match object.remove("error") {
                Some(error) if !error.is_null() => Err(RpcError {
                    code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    data: error.get("data").cloned(),
                }),
                _ => Ok(object.remove("result").unwrap_or(Value::Null)),
            };
            Message::Response { id, outcome }
        }
        _ => Message::Invalid {
            id: Value::Null,
            error: RpcError::new(
                code::INVALID_REQUEST,
                "a message is a request, a notification or a response",
            ),
        },
    }
}

/// What reading a line found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Line {
    /// A whole line, in the buffer, without its newline.
    Whole,
    /// A line longer than [`MAX_LINE_BYTES`], read past and dropped, its beginning in the buffer.
    TooLong,
}

/// How much of a line too long to be read is kept: where whoever wrote it says which request it is.
const BEGINNING: usize = 4 * 1024;

/// Which request the line that `began` so is, where that is said before what it holds.
pub(crate) fn id_of(began: &[u8]) -> Value {
    let began = String::from_utf8_lossy(began);
    let before = began.split("\"params\"").next().unwrap_or_default();
    let Some((_, rest)) = before.split_once("\"id\"") else {
        return Value::Null;
    };
    let rest = rest.trim_start().trim_start_matches(':');
    let mut values = serde_json::Deserializer::from_str(rest).into_iter::<Value>();
    match values.next() {
        Some(Ok(id @ (Value::Number(_) | Value::String(_)))) => id,
        _ => Value::Null,
    }
}

/// Read the next line into `buffer`, holding at most [`MAX_LINE_BYTES`] of
/// it; `None` once the input has ended with nothing more.
///
/// # Errors
///
/// Returns the input's error.
pub(crate) async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> std::io::Result<Option<Line>> {
    buffer.clear();
    let mut too_long = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(match (buffer.is_empty() && !too_long, too_long) {
                (true, _) => None,
                (false, true) => Some(Line::TooLong),
                (false, false) => Some(Line::Whole),
            });
        }
        let (taken, ended) = match available.iter().position(|byte| *byte == b'\n') {
            Some(at) => (at, true),
            None => (available.len(), false),
        };
        if !too_long {
            if buffer.len() + taken > MAX_LINE_BYTES {
                too_long = true;
                buffer.extend_from_slice(&available[..taken.min(BEGINNING)]);
                buffer.truncate(BEGINNING);
            } else {
                buffer.extend_from_slice(&available[..taken]);
            }
        }
        reader.consume(taken + usize::from(ended));
        if ended {
            return Ok(Some(if too_long { Line::TooLong } else { Line::Whole }));
        }
    }
}

type Waiting = oneshot::Sender<Result<Value, RpcError>>;

/// The editor, as this side writes to it.
#[derive(Debug, Clone)]
pub(crate) struct Peer {
    inner: Arc<PeerInner>,
}

#[derive(Debug)]
struct PeerInner {
    lines: mpsc::Sender<String>,
    /// This side's requests the editor has not answered, by their id.
    pending: std::sync::Mutex<HashMap<i64, Waiting>>,
    next_id: AtomicI64,
}

impl Peer {
    /// A peer writing to `output`, and the task that writes.
    pub(crate) fn start<W>(output: W) -> (Self, tokio::task::JoinHandle<()>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (lines, mut queued) = mpsc::channel::<String>(OUTBOUND_LINES);
        let writer = tokio::spawn(async move {
            let mut output = output;
            while let Some(line) = queued.recv().await {
                // Compact JSON escapes every newline inside a string, so the
                // only one written is the delimiter.
                let written = async {
                    output.write_all(line.as_bytes()).await?;
                    output.write_all(b"\n").await?;
                    output.flush().await
                };
                if written.await.is_err() {
                    break;
                }
            }
        });
        (
            Self {
                inner: Arc::new(PeerInner {
                    lines,
                    pending: std::sync::Mutex::default(),
                    next_id: AtomicI64::new(0),
                }),
            },
            writer,
        )
    }

    async fn send(&self, message: &Value) {
        // A closed writer is an editor gone; there is no one to tell.
        let _ = self.inner.lines.send(message.to_string()).await;
    }

    /// Send a notification.
    pub(crate) async fn notify(&self, method: &str, params: Value) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method, "params": params }))
            .await;
    }

    /// Answer the editor's request `id`.
    pub(crate) async fn respond(&self, id: Value, outcome: Result<Value, RpcError>) {
        let message = match outcome {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error.to_value() }),
        };
        self.send(&message).await;
    }

    /// Send a request; its id, and where its answer arrives.
    pub(crate) async fn request(
        &self,
        method: &str,
        params: Value,
    ) -> (i64, oneshot::Receiver<Result<Value, RpcError>>) {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending().insert(id, tx);
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .await;
        (id, rx)
    }

    /// Route the editor's answer to one of this side's requests.
    pub(crate) fn answered(&self, id: &Value, outcome: Result<Value, RpcError>) {
        let Some(id) = id.as_i64() else {
            return;
        };
        if let Some(waiting) = self.pending().remove(&id) {
            let _ = waiting.send(outcome);
        }
    }

    /// Give up on every request the editor has not answered, as its input
    /// has ended.
    pub(crate) fn abandon(&self) {
        self.pending().clear();
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, HashMap<i64, Waiting>> {
        self.inner
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A line too long to be read is still somebody's request, which is answered by its own name.
    #[tokio::test]
    async fn a_line_too_long_says_which_request_it_was() {
        use tokio::io::AsyncReadExt as _;
        for (began, id) in [
            (
                r#"{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{"id":9"#,
                json!(7),
            ),
            (
                r#"{"method":"session/prompt", "id" : "a-1", "params":{"#,
                json!("a-1"),
            ),
            (
                r#"{"method":"session/prompt","params":{"id":9"#,
                Value::Null,
            ),
            ("not one", Value::Null),
        ] {
            assert_eq!(id_of(began.as_bytes()), id, "{began}");
        }
        let began = r#"{"jsonrpc":"2.0","id":7,"method":"x","params":{"a":""#;
        let long = tokio::io::repeat(b'x').take(MAX_LINE_BYTES as u64 + 10);
        let input = began.as_bytes().chain(long).chain(&b"\"}}\n{}\n"[..]);
        let mut input = tokio::io::BufReader::new(input);
        let mut line = Vec::new();
        let read = read_line(&mut input, &mut line).await.unwrap();
        assert_eq!(read, Some(Line::TooLong));
        assert_eq!(id_of(&line), json!(7));
        assert_eq!(
            read_line(&mut input, &mut line).await.unwrap(),
            Some(Line::Whole)
        );
        assert_eq!(line, b"{}");
    }

    #[test]
    fn each_kind_of_message_is_told_apart() {
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
            Message::Request { .. }
        ));
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","method":"session/cancel","params":{}}"#),
            Message::Notification { .. }
        ));
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","id":3,"result":{"outcome":{"outcome":"cancelled"}}}"#),
            Message::Response { outcome: Ok(_), .. }
        ));
        let Message::Response {
            outcome: Err(error),
            ..
        } = parse(br#"{"jsonrpc":"2.0","id":3,"error":{"code":-32800,"message":"no"}}"#)
        else {
            panic!("an error response")
        };
        // What an editor answers a request this side withdrew with.
        assert_eq!(error.code, -32800);
        for (line, expected) in [
            (&b"not json"[..], code::PARSE_ERROR),
            (b"[]", code::INVALID_REQUEST),
            (
                br#"{"jsonrpc":"2.0","id":{},"method":"x"}"#,
                code::INVALID_REQUEST,
            ),
            (br#"{"jsonrpc":"2.0","id":1}"#, code::INVALID_REQUEST),
        ] {
            let Message::Invalid { error, .. } = parse(line) else {
                panic!("{}", String::from_utf8_lossy(line))
            };
            assert_eq!(error.code, expected);
        }
    }

    #[tokio::test]
    async fn a_line_too_long_is_read_past_and_the_next_is_whole() {
        let mut input = vec![b'x'; MAX_LINE_BYTES + 10];
        input.extend_from_slice(b"\n{\"a\":1}\n");
        let mut reader = tokio::io::BufReader::new(&input[..]);
        let mut buffer = Vec::new();
        assert_eq!(
            read_line(&mut reader, &mut buffer).await.unwrap(),
            Some(Line::TooLong)
        );
        assert_eq!(buffer.len(), BEGINNING);
        assert_eq!(
            read_line(&mut reader, &mut buffer).await.unwrap(),
            Some(Line::Whole)
        );
        assert_eq!(buffer, b"{\"a\":1}");
        assert_eq!(read_line(&mut reader, &mut buffer).await.unwrap(), None);
    }
}
