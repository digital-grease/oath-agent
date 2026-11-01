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
//! Had at each request from the supply the gateway gives, which is where
//! `secrets.use` is checked and an OAuth session renewed, and sent in its
//! header and nowhere else: as a bearer token in `Authorization` unless the
//! configuration names another header. Nothing here keeps it past the
//! request. An editor's server's headers are supplied the same way, at each
//! request, and sent as given.
//!
//! # A `401` and a `403`
//!
//! Read as the refusals they are, never as a transport failure: a `401`'s
//! `WWW-Authenticate` challenge is told to the supply, which may renew the
//! credential, and the request is sent once more, a request the server refused
//! before acting and so not a blind retry of an ambiguous one. A second `401`,
//! or a supply that cannot renew, is the supply's refusal; a `403` naming
//! `insufficient_scope` is too. The transport never sends a request a third
//! time.

use std::sync::Arc;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;

use oath_core::secret::Secret;

use super::auth::{Challenge, CredentialSupplier};
use super::jsonrpc::{Incoming, McpError, classify, is_id, refusal};
use super::transport::{Exchange, Transport};
use crate::http::{EventStream, HttpClient, HttpReply, read_all};

/// The largest body or event read. **Provisional**: as an stdio line is
/// bounded, with room for a stream's framing.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;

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

    fn headers(&self, credential: Option<&Secret>) -> Result<Vec<(String, String)>, McpError> {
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
        if let (Some((header, _)), Some(secret)) = (&self.credential, credential) {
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

    /// Send `body` once, with `credential`.
    async fn send(&self, body: &[u8], credential: Option<&Secret>) -> Result<HttpReply, McpError> {
        Ok(self
            .client
            .post(&self.url, self.headers(credential)?, body.to_vec())
            .await?)
    }

    /// Send `body`, with the supply's credential; after a `401`, once more
    /// with a renewed one, and never a third time.
    async fn send_authorized(&self, body: &[u8]) -> Result<HttpReply, McpError> {
        let Some((_, supply)) = &self.credential else {
            let reply = self.send(body, None).await?;
            return match reply.status {
                401 => Err(McpError::Unauthorized(challenge_of(&reply))),
                _ => Ok(reply),
            };
        };
        let sent = supply.credential().await?;
        let reply = self.send(body, Some(&sent)).await?;
        let reply = if reply.status == 401 {
            let challenge = challenge_of(&reply);
            drop(reply);
            supply.refused(&sent, &challenge).await?;
            let renewed = supply.credential().await?;
            let again = self.send(body, Some(&renewed)).await?;
            if again.status == 401 {
                return Err(supply.refused_again(challenge_of(&again)));
            }
            again
        } else {
            reply
        };
        if reply.status == 403 {
            let challenge = challenge_of(&reply);
            if challenge.wants_more_scope() {
                return Err(supply.more_scope(challenge));
            }
        }
        Ok(reply)
    }

    async fn post(&self, message: &Value) -> Result<HttpReply, McpError> {
        let body = serde_json::to_vec(message).map_err(|e| McpError::Protocol(e.to_string()))?;
        let had_session = self.session.lock().expect("unpoisoned").is_some();
        let reply = self.send_authorized(&body).await?;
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

/// The challenge a refusal carries.
fn challenge_of(reply: &HttpReply) -> Challenge {
    Challenge::parse(reply.header("www-authenticate"))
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
            let body = read_all(reply.body.as_mut(), MAX_BODY_BYTES).await?;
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
            let mut events = EventStream::new(MAX_BODY_BYTES);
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
