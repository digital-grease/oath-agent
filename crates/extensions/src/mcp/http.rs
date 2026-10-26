//! The streamable HTTP transport.
//!
//! Each message is a POST to the server's endpoint. A request's answer comes
//! back as a JSON body or as an event stream, which is read event by event
//! until the answer arrives, so a stream the server leaves open does not
//! hold the client. After initialization every request carries the
//! `MCP-Protocol-Version` agreed, and the `Mcp-Session-Id` the server gave,
//! if it gave one; a 404 for a request with a session says the session ended,
//! and the client initializes again. HTTPS always, except to a loopback
//! address.
//!
//! # The credential
//!
//! Resolved at each request, by a function the gateway gives, which is where
//! `secrets.use` is checked, and sent in its header and nowhere else: as a
//! bearer token in `Authorization` unless the configuration names another
//! header. Nothing here keeps it past the request. An editor's server's
//! headers are supplied the same way, at each request, and sent as given.

use std::sync::Arc;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;

use oath_core::secret::Secret;

use super::jsonrpc::{Incoming, McpError, classify, is_id, refusal};
use super::transport::{Exchange, Transport};

/// The largest body or event read. **Provisional**: as an stdio line is
/// bounded, with room for a stream's framing.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;

/// A response, its body read a chunk at a time.
pub struct HttpReply {
    /// The status code.
    pub status: u16,
    /// Headers, by lowercase name.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Box<dyn Chunks>,
}

impl std::fmt::Debug for HttpReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpReply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl HttpReply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A body, a chunk at a time.
#[async_trait]
pub trait Chunks: Send {
    /// The next chunk, or `None` at the end.
    async fn next(&mut self) -> Option<Result<Vec<u8>, McpError>>;
}

/// A POST. A seam, so the transport can be tested without a server.
#[async_trait]
pub trait HttpClient: Send + Sync + std::fmt::Debug {
    /// POST `body` to `url` with `headers`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Transport`] when no response arrives.
    async fn post(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpReply, McpError>;
}

/// Resolves the integration's credential for one request.
pub type CredentialSupplier = Arc<dyn Fn() -> Result<Secret, McpError> + Send + Sync>;

/// Supplies an editor's server's headers for one request, each sent as
/// given.
pub type HeaderSupplier = Arc<dyn Fn() -> Result<Vec<(String, Secret)>, McpError> + Send + Sync>;

/// The transport to a remote server.
pub struct HttpTransport {
    url: String,
    client: Arc<dyn HttpClient>,
    credential: Option<(String, CredentialSupplier)>,
    held: Option<HeaderSupplier>,
    session: Mutex<Option<String>>,
    revision: Mutex<Option<String>>,
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTransport")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl HttpTransport {
    /// The transport to `url`, with the credential `credential` supplies sent
    /// in `header`, a bearer token in `Authorization` when `header` is
    /// `None`.
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        client: Arc<dyn HttpClient>,
        credential: Option<(Option<String>, CredentialSupplier)>,
    ) -> Self {
        Self {
            url: url.into(),
            client,
            credential: credential
                .map(|(header, supply)| (header.unwrap_or_else(|| "authorization".into()), supply)),
            held: None,
            session: Mutex::new(None),
            revision: Mutex::new(None),
        }
    }

    /// The same transport, sending the headers `held` supplies with every
    /// request, each as given: an editor's server's, whose values the host
    /// holds for its session.
    #[must_use]
    pub fn with_headers(mut self, held: HeaderSupplier) -> Self {
        self.held = Some(held);
        self
    }

    fn headers(&self) -> Result<Vec<(String, String)>, McpError> {
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
        ];
        if let Some(revision) = self.revision.lock().expect("unpoisoned").clone() {
            headers.push(("mcp-protocol-version".to_owned(), revision));
        }
        if let Some(session) = self.session.lock().expect("unpoisoned").clone() {
            headers.push(("mcp-session-id".to_owned(), session));
        }
        if let Some((header, supply)) = &self.credential {
            let secret = supply()?;
            let value = if header.eq_ignore_ascii_case("authorization") {
                format!("Bearer {}", secret.expose_to_send())
            } else {
                secret.expose_to_send().to_owned()
            };
            headers.push((header.clone(), value));
        }
        if let Some(supply) = &self.held {
            for (name, value) in supply()? {
                headers.push((name, value.expose_to_send().to_owned()));
            }
        }
        Ok(headers)
    }

    async fn post(&self, message: &Value) -> Result<HttpReply, McpError> {
        let body = serde_json::to_vec(message).map_err(|e| McpError::Protocol(e.to_string()))?;
        let had_session = self.session.lock().expect("unpoisoned").is_some();
        let reply = self.client.post(&self.url, self.headers()?, body).await?;
        if reply.status == 404 && had_session {
            *self.session.lock().expect("unpoisoned") = None;
            return Err(McpError::SessionExpired);
        }
        if let Some(session) = reply.header("mcp-session-id") {
            let visible = !session.is_empty()
                && session.len() <= 256
                && session.chars().all(|c| ('\x21'..='\x7e').contains(&c));
            if !visible {
                return Err(McpError::Protocol(
                    "a session id that is not visible ASCII".into(),
                ));
            }
            *self.session.lock().expect("unpoisoned") = Some(session.to_owned());
        }
        Ok(reply)
    }

    async fn answer(&self, id: &Value) {
        // A server's own request is refused; the refusal's own fate is not
        // the client's concern.
        if let Ok(mut reply) = self.post(&refusal(id)).await {
            while reply.body.next().await.is_some() {}
        }
    }
}

/// Read a whole body, bounded.
async fn read_all(body: &mut dyn Chunks) -> Result<Vec<u8>, McpError> {
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk?);
        if out.len() > MAX_BODY_BYTES {
            return Err(McpError::TooLarge("a response body"));
        }
    }
    Ok(out)
}

#[async_trait]
impl Transport for HttpTransport {
    async fn exchange(&self, request: &Value, id: u64) -> Result<Exchange, McpError> {
        let mut reply = self.post(request).await?;
        if !(200..300).contains(&reply.status) {
            return Err(McpError::Transport(format!("status {}", reply.status)));
        }
        let content_type = reply
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut notifications = Vec::new();
        if content_type.starts_with("application/json") {
            let body = read_all(reply.body.as_mut()).await?;
            let value: Value = serde_json::from_slice(&body)
                .map_err(|_| McpError::Protocol("a body that is not JSON".into()))?;
            let messages = match value {
                Value::Array(batch) => batch,
                single => vec![single],
            };
            let mut answer = None;
            for message in messages {
                match classify(message)? {
                    Incoming::Response {
                        id: answered,
                        outcome,
                    } if is_id(&answered, id) => {
                        answer = Some(outcome);
                    }
                    Incoming::Response { .. } => {}
                    Incoming::Request { id, .. } => self.answer(&id).await,
                    Incoming::Notification { method, .. } => {
                        super::transport::keep_notification(&mut notifications, method);
                    }
                }
            }
            let outcome =
                answer.ok_or_else(|| McpError::Protocol("no answer to the request".into()))?;
            return Ok(Exchange {
                outcome,
                notifications,
            });
        }
        if content_type.starts_with("text/event-stream") {
            let mut events = EventStream::default();
            loop {
                let Some(chunk) = reply.body.next().await else {
                    return Err(McpError::Protocol(
                        "the stream ended before the answer".into(),
                    ));
                };
                events.push(&chunk?)?;
                while let Some(data) = events.next_data() {
                    let message: Value = serde_json::from_str(&data)
                        .map_err(|_| McpError::Protocol("an event that is not JSON".into()))?;
                    match classify(message)? {
                        Incoming::Response {
                            id: answered,
                            outcome,
                        } if is_id(&answered, id) => {
                            return Ok(Exchange {
                                outcome,
                                notifications,
                            });
                        }
                        Incoming::Response { .. } => {}
                        Incoming::Request { id, .. } => self.answer(&id).await,
                        Incoming::Notification { method, .. } => {
                            super::transport::keep_notification(&mut notifications, method);
                        }
                    }
                }
            }
        }
        Err(McpError::Protocol(
            "a response that is neither JSON nor an event stream".into(),
        ))
    }

    async fn notify(&self, notification: &Value) -> Result<(), McpError> {
        // A notification's answer is its status alone. Its body is dropped
        // unread, so a server that never ends one cannot hold the client.
        let reply = self.post(notification).await?;
        drop(reply.body);
        if (200..300).contains(&reply.status) {
            Ok(())
        } else {
            Err(McpError::Transport(format!("status {}", reply.status)))
        }
    }

    fn agreed(&self, revision: &str) {
        *self.revision.lock().expect("unpoisoned") = Some(revision.to_owned());
    }
}

/// Server-sent events, parsed as they arrive: each event's `data` lines,
/// joined.
#[derive(Debug, Default)]
struct EventStream {
    buffer: Vec<u8>,
    ready: std::collections::VecDeque<String>,
}

impl EventStream {
    fn push(&mut self, chunk: &[u8]) -> Result<(), McpError> {
        self.buffer.extend_from_slice(chunk);
        loop {
            let normalized = self.find_boundary();
            let Some((end, skip)) = normalized else {
                break;
            };
            let event: Vec<u8> = self.buffer.drain(..end + skip).take(end).collect();
            let text = String::from_utf8(event)
                .map_err(|_| McpError::Protocol("an event that is not UTF-8".into()))?;
            let data: Vec<&str> = text
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(|d| d.strip_prefix(' ').unwrap_or(d))
                .collect();
            if !data.is_empty() {
                self.ready.push_back(data.join("\n"));
            }
        }
        if self.buffer.len() > MAX_BODY_BYTES {
            return Err(McpError::TooLarge("an event"));
        }
        Ok(())
    }

    /// Where the first event ends, and how long its blank-line boundary is.
    fn find_boundary(&self) -> Option<(usize, usize)> {
        let b = &self.buffer;
        (0..b.len()).find_map(|i| {
            if b[i..].starts_with(b"\r\n\r\n") {
                Some((i, 4))
            } else if b[i..].starts_with(b"\n\n") {
                Some((i, 2))
            } else {
                None
            }
        })
    }

    fn next_data(&mut self) -> Option<String> {
        self.ready.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_parsed_as_they_arrive() {
        let mut events = EventStream::default();
        events.push(b"event: message\ndata: {\"a\":").unwrap();
        assert_eq!(events.next_data(), None);
        events
            .push(b"1}\n\n: comment\n\ndata: x\r\ndata: y\r\n\r\n")
            .unwrap();
        assert_eq!(events.next_data().as_deref(), Some("{\"a\":1}"));
        assert_eq!(events.next_data().as_deref(), Some("x\ny"));
        assert_eq!(events.next_data(), None);
    }
}
