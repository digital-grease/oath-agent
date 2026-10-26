//! The host's end of A2A 1.0 over JSON-RPC (A2A 1.0).
//!
//! Four methods, all the host needs to work outbound only: `SendMessage`,
//! which creates a task or continues one and returns at once
//! (`returnImmediately`), `GetTask`, `CancelTask`, and `SubscribeToTask`,
//! whose answer is a stream of the task's updates. No push notification is
//! asked for and nothing listens. Every request carries `A2A-Version: 1.0`, and
//! the interface's tenant when it names one.
//!
//! What the agent says is converted here into this crate's own shapes,
//! [`TaskView`] and the rest, its states into the domain's
//! [`RemoteTaskState`]; nothing past this edge speaks A2A. An unknown state is
//! not guessed at: it fails as a malformed answer.
//!
//! # Whether a request reached the agent
//!
//! A send creates a task this host cannot name until the answer arrives, and
//! the protocol requires no server to recognize a send repeated (A2A 1.0). So
//! every failure says whether the request may have reached the agent
//! ([`A2aError::sent_maybe`]): a send that may have is never repeated;
//! following and cancelling a task already named are safe to repeat.
//!
//! # The credential
//!
//! Resolved at each request by a function its caller gives, which is where
//! `secrets.use` is checked, and sent in its header and nowhere else, a
//! bearer token in `Authorization` unless the configuration names another
//! (A2A 1.0). Nothing here keeps it past the request.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use oath_core::remote_agent::RemoteTaskState;
use oath_core::secret::Secret;

use crate::encoding::{decode_base64, encode_base64};
use crate::http::{EventStream, HttpClient, HttpError, HttpReply, read_all};

/// The version every request names (A2A 1.0).
pub const A2A_VERSION: &str = "1.0";

/// The largest answer read, or stream event. **Provisional**: as an MCP
/// server's; a task's artifacts beyond it are the remote agent's to keep, and
/// the answer is refused rather than cut.
pub const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;

/// How long a request other than a stream may take. **Provisional**: a send
/// returns as soon as its task is created, and a read or a cancel is quick;
/// past this, the answer is taken as lost.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// JSON-RPC's own codes and A2A's, by name (A2A 1.0).
pub mod code {
    /// The task is not known, or not this caller's.
    pub const TASK_NOT_FOUND: i64 = -32001;
    /// The task cannot be cancelled: it has ended.
    pub const TASK_NOT_CANCELABLE: i64 = -32002;
    /// The operation is not supported: streaming, or a task that ended.
    pub const UNSUPPORTED_OPERATION: i64 = -32004;
    /// The protocol version is not one the agent speaks.
    pub const VERSION_NOT_SUPPORTED: i64 = -32009;
}

/// Resolves the remote agent's credential for one request.
pub type CredentialSupplier = Arc<dyn Fn() -> Result<Secret, String> + Send + Sync>;

/// Why a request got no answer, or got a refusal.
///
/// Carries nothing that quotes a credential, and a remote message cut.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum A2aError {
    /// Nothing reached the agent: the request could not be made.
    #[error("nothing was sent: {0}")]
    NotSent(String),
    /// The request may have reached the agent, and its answer was lost.
    #[error("the request was sent and its answer was lost: {0}")]
    Lost(String),
    /// An answer arrived that is not one this host can read: the request
    /// reached the agent, and what it did is not known.
    #[error("the agent's answer is not A2A this host reads: {0}")]
    Malformed(String),
    /// The agent answered with a JSON-RPC error: it did not do what was
    /// asked.
    #[error("the agent refused: {message} ({code})")]
    Refused {
        /// Its code.
        code: i64,
        /// Its message, cut and shown safely.
        message: String,
    },
    /// The agent's server answered with an HTTP status that is not success.
    #[error("the agent's server answered {0}")]
    Status(u16),
    /// The credential could not be used; nothing was sent.
    #[error("the remote agent's credential could not be used: {0}")]
    Credential(String),
}

impl A2aError {
    /// Whether the request may have reached the agent and done what it
    /// asked: a lost or unreadable answer, a server error or a timeout
    /// status. A refusal, a client error status and anything before
    /// sending did not.
    #[must_use]
    pub const fn sent_maybe(&self) -> bool {
        match self {
            Self::Lost(_) | Self::Malformed(_) => true,
            Self::Status(status) => *status == 408 || *status >= 500,
            Self::NotSent(_) | Self::Refused { .. } | Self::Credential(_) => false,
        }
    }
}

impl From<HttpError> for A2aError {
    fn from(error: HttpError) -> Self {
        if error.sent_maybe() {
            Self::Lost(error.to_string())
        } else {
            Self::NotSent(error.to_string())
        }
    }
}

/// A file sent with a message, its bytes inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundFile {
    /// Its name, as the agent is shown it.
    pub name: String,
    /// Its media type.
    pub media_type: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// A message to a remote agent, from this host as its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    /// Its identity, unique, the host's: a server that recognizes a message
    /// sent twice knows it by this (A2A 1.0).
    pub message_id: String,
    /// The task it continues, for an answer to a task's question.
    pub task_id: Option<String>,
    /// The context it belongs to, as the agent named it.
    pub context_id: Option<String>,
    /// Its words.
    pub text: String,
    /// Its files.
    pub files: Vec<OutboundFile>,
}

/// A part of what the agent said.
#[derive(Debug, Clone, PartialEq)]
pub enum PartView {
    /// Text.
    Text {
        /// The text.
        text: String,
        /// Its media type, if given.
        media_type: Option<String>,
    },
    /// Structured data.
    Data {
        /// The data.
        data: Value,
        /// Its media type, if given.
        media_type: Option<String>,
    },
    /// A file's bytes, given inline.
    File {
        /// Its name, if given.
        name: Option<String>,
        /// Its media type, if given.
        media_type: Option<String>,
        /// Its bytes.
        bytes: Vec<u8>,
    },
    /// A file named by URL, which this host does not fetch.
    Link {
        /// Its name, if given.
        name: Option<String>,
        /// Its media type, if given.
        media_type: Option<String>,
        /// The URL.
        url: String,
    },
}

/// A message from the agent.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageView {
    /// Its identity.
    pub message_id: String,
    /// Its parts.
    pub parts: Vec<PartView>,
}

/// An artifact of a task.
#[derive(Debug, Clone, PartialEq)]
pub struct ArtifactView {
    /// Its identity, unique within its task.
    pub artifact_id: String,
    /// Its name, if given.
    pub name: Option<String>,
    /// Its description, if given.
    pub description: Option<String>,
    /// Its parts.
    pub parts: Vec<PartView>,
}

/// A task, as the agent reported it.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskView {
    /// The agent's identity for it.
    pub id: String,
    /// The context it belongs to.
    pub context_id: Option<String>,
    /// Its state.
    pub state: RemoteTaskState,
    /// What the agent said with its state, if anything: a question, for a
    /// task waiting for input.
    pub status_message: Option<MessageView>,
    /// Its artifacts so far.
    pub artifacts: Vec<ArtifactView>,
}

/// What a send produced.
#[derive(Debug, Clone, PartialEq)]
pub enum Sent {
    /// A task, which goes on.
    Task(TaskView),
    /// A reply with no task: the agent answered at once, and nothing goes
    /// on (A2A 1.0).
    Message(MessageView),
}

/// One update from a task's stream.
#[derive(Debug, Clone, PartialEq)]
pub enum Update {
    /// The task whole: the first update of a subscription, and perhaps the
    /// last.
    Task(TaskView),
    /// Its state changed.
    Status {
        /// The task.
        task_id: String,
        /// Its new state.
        state: RemoteTaskState,
        /// What the agent said with it.
        message: Option<MessageView>,
    },
    /// An artifact, or a part of one.
    Artifact {
        /// The task.
        task_id: String,
        /// The artifact, or its next parts.
        artifact: ArtifactView,
        /// Whether these parts follow those already sent of it.
        append: bool,
        /// Whether these are its last parts.
        last_chunk: bool,
    },
    /// A message with no task.
    Message(MessageView),
}

/// A client of one remote agent's interface.
pub struct A2aClient {
    http: Arc<dyn HttpClient>,
    endpoint: String,
    tenant: Option<String>,
    credential: Option<(String, CredentialSupplier)>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for A2aClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A2aClient")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl A2aClient {
    /// A client of the interface at `endpoint`, naming `tenant` in each
    /// request when the interface has one, and sending the credential
    /// `credential` supplies in `header`, a bearer token in `Authorization`
    /// when `header` is `None`.
    #[must_use]
    pub fn new(
        http: Arc<dyn HttpClient>,
        endpoint: impl Into<String>,
        tenant: Option<String>,
        credential: Option<(Option<String>, CredentialSupplier)>,
    ) -> Self {
        Self {
            http,
            endpoint: endpoint.into(),
            tenant,
            credential: credential
                .map(|(header, supply)| (header.unwrap_or_else(|| "authorization".into()), supply)),
            next_id: AtomicU64::new(1),
        }
    }

    fn headers(&self, accept: &str) -> Result<Vec<(String, String)>, A2aError> {
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".to_owned(), accept.to_owned()),
            ("a2a-version".to_owned(), A2A_VERSION.to_owned()),
        ];
        if let Some((header, supply)) = &self.credential {
            let secret = supply().map_err(A2aError::Credential)?;
            let value = if header.eq_ignore_ascii_case("authorization") {
                format!("Bearer {}", secret.expose_to_send())
            } else {
                secret.expose_to_send().to_owned()
            };
            headers.push((header.clone(), value));
        }
        Ok(headers)
    }

    fn request(&self, method: &str, mut params: Value) -> (u64, Vec<u8>) {
        if let (Some(tenant), Some(object)) = (&self.tenant, params.as_object_mut()) {
            object.insert("tenant".into(), json!(tenant));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({"jsonrpc": "2.0", "id": id.to_string(), "method": method,
                          "params": params});
        (id, serde_json::to_vec(&body).expect("a value serializes"))
    }

    /// One request and its answer's result.
    async fn call(&self, method: &str, params: Value) -> Result<Value, A2aError> {
        let headers = self.headers("application/json")?;
        let (id, body) = self.request(method, params);
        let exchange = async {
            let mut reply = self.http.post(&self.endpoint, headers, body).await?;
            if !(200..300).contains(&reply.status) {
                return Err(A2aError::Status(reply.status));
            }
            let bytes = read_all(reply.body.as_mut(), MAX_ANSWER_BYTES)
                .await
                .map_err(|e| match e {
                    HttpError::TooLarge(_) => A2aError::Malformed(format!(
                        "an answer larger than {MAX_ANSWER_BYTES} bytes"
                    )),
                    other => A2aError::Lost(other.to_string()),
                })?;
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|_| A2aError::Malformed("an answer that is not JSON".into()))?;
            answer_of(value, id)
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| A2aError::Lost("no answer in time".into()))?
    }

    /// Send `message`, creating a task or continuing the one it names, and
    /// return as soon as the agent has taken it (A2A 1.0).
    ///
    /// # Errors
    ///
    /// Returns [`A2aError`]; whether the message may have been taken is
    /// [`A2aError::sent_maybe`].
    pub async fn send(&self, message: &Outbound) -> Result<Sent, A2aError> {
        let mut parts = vec![json!({"text": message.text, "mediaType": "text/plain"})];
        parts.extend(message.files.iter().map(|f| {
            json!({"raw": encode_base64(&f.bytes), "filename": f.name, "mediaType": f.media_type})
        }));
        let mut wire = json!({"messageId": message.message_id, "role": "ROLE_USER",
                              "parts": parts});
        if let Some(task) = &message.task_id {
            wire["taskId"] = json!(task);
        }
        if let Some(context) = &message.context_id {
            wire["contextId"] = json!(context);
        }
        let result = self
            .call(
                "SendMessage",
                json!({"message": wire,
                       "configuration": {"returnImmediately": true, "historyLength": 0}}),
            )
            .await?;
        let response: WireSendResponse = serde_json::from_value(result).map_err(|_| {
            A2aError::Malformed("a send's answer is not a task or a message".into())
        })?;
        match (response.task, response.message) {
            (Some(task), None) => Ok(Sent::Task(task.view()?)),
            (None, Some(message)) => Ok(Sent::Message(message.view()?)),
            _ => Err(A2aError::Malformed(
                "a send's answer is exactly one of a task and a message".into(),
            )),
        }
    }

    /// The task `task_id` as the agent has it now.
    ///
    /// # Errors
    ///
    /// Returns [`A2aError`]. A read is safe to repeat.
    pub async fn get(&self, task_id: &str) -> Result<TaskView, A2aError> {
        let result = self
            .call("GetTask", json!({"id": task_id, "historyLength": 0}))
            .await?;
        task_of(result)
    }

    /// Ask the agent to cancel the task `task_id`; the task as it then is.
    ///
    /// # Errors
    ///
    /// Returns [`A2aError`]; [`code::TASK_NOT_CANCELABLE`] for one that has
    /// ended. A cancel is safe to repeat.
    pub async fn cancel(&self, task_id: &str) -> Result<TaskView, A2aError> {
        let result = self.call("CancelTask", json!({"id": task_id})).await?;
        task_of(result)
    }

    /// Subscribe to the task `task_id`'s updates: the task as it is first,
    /// then each change, until it ends or waits (A2A 1.0).
    ///
    /// # Errors
    ///
    /// Returns [`A2aError`]; [`code::UNSUPPORTED_OPERATION`] for an agent
    /// that does not stream, or a task that has ended.
    pub async fn subscribe(&self, task_id: &str) -> Result<Updates, A2aError> {
        let headers = self.headers("text/event-stream")?;
        let (id, body) = self.request("SubscribeToTask", json!({"id": task_id}));
        let mut reply = tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.http.post(&self.endpoint, headers, body),
        )
        .await
        .map_err(|_| A2aError::Lost("no answer in time".into()))??;
        if !(200..300).contains(&reply.status) {
            return Err(A2aError::Status(reply.status));
        }
        // An agent refusing to stream answers with a JSON-RPC error, in an
        // ordinary JSON body.
        if reply.media_type() == "application/json" {
            let bytes = read_all(reply.body.as_mut(), MAX_ANSWER_BYTES).await?;
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|_| A2aError::Malformed("an answer that is not JSON".into()))?;
            answer_of(value, id)?;
            return Err(A2aError::Malformed(
                "a subscription answered without a stream".into(),
            ));
        }
        if reply.media_type() != "text/event-stream" {
            return Err(A2aError::Malformed(
                "a subscription's answer is not an event stream".into(),
            ));
        }
        Ok(Updates {
            reply,
            events: EventStream::new(MAX_ANSWER_BYTES),
            id,
            ended: false,
        })
    }
}

/// A task's updates, as they arrive.
pub struct Updates {
    reply: HttpReply,
    events: EventStream,
    id: u64,
    ended: bool,
}

impl std::fmt::Debug for Updates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updates").finish_non_exhaustive()
    }
}

impl Updates {
    /// The next update, or `None` once the stream has ended. The caller
    /// bounds the wait.
    ///
    /// # Errors
    ///
    /// Returns [`A2aError`] for a stream broken or unreadable; the task
    /// itself goes on, and is read again with [`A2aClient::get`].
    pub async fn next(&mut self) -> Option<Result<Update, A2aError>> {
        loop {
            if let Some(data) = self.events.next_data() {
                let value: Value = match serde_json::from_str(&data) {
                    Ok(value) => value,
                    Err(_) => {
                        self.ended = true;
                        return Some(Err(A2aError::Malformed("an event that is not JSON".into())));
                    }
                };
                let update = answer_of(value, self.id).and_then(|result| {
                    serde_json::from_value::<WireStreamResponse>(result)
                        .map_err(|_| A2aError::Malformed("an update that is not A2A's".into()))
                        .and_then(WireStreamResponse::update)
                });
                if update.is_err() {
                    self.ended = true;
                }
                return Some(update);
            }
            if self.ended {
                return None;
            }
            match self.reply.body.next().await {
                None => {
                    self.ended = true;
                    return None;
                }
                Some(Err(e)) => {
                    self.ended = true;
                    return Some(Err(A2aError::Lost(e.to_string())));
                }
                Some(Ok(chunk)) => {
                    if let Err(e) = self.events.push(&chunk) {
                        self.ended = true;
                        return Some(Err(A2aError::Malformed(e.to_string())));
                    }
                }
            }
        }
    }
}

/// The result of the answer to request `id`, or its error.
fn answer_of(value: Value, id: u64) -> Result<Value, A2aError> {
    let Value::Object(mut object) = value else {
        return Err(A2aError::Malformed(
            "an answer that is not an object".into(),
        ));
    };
    let answered = match object.get("id") {
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        Some(Value::Number(n)) => n.as_u64(),
        _ => None,
    };
    if answered != Some(id) {
        return Err(A2aError::Malformed("an answer to another request".into()));
    }
    if let Some(error) = object.remove("error") {
        let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .map_or_else(String::new, |m| super::card::shown(m, 200));
        return Err(A2aError::Refused { code, message });
    }
    object
        .remove("result")
        .ok_or_else(|| A2aError::Malformed("an answer with no result".into()))
}

fn task_of(result: Value) -> Result<TaskView, A2aError> {
    serde_json::from_value::<WireTask>(result)
        .map_err(|_| A2aError::Malformed("an answer that is not a task".into()))?
        .view()
}

fn state_of(state: &str) -> Result<RemoteTaskState, A2aError> {
    Ok(match state {
        "TASK_STATE_SUBMITTED" => RemoteTaskState::Submitted,
        "TASK_STATE_WORKING" => RemoteTaskState::Working,
        "TASK_STATE_INPUT_REQUIRED" => RemoteTaskState::InputRequired,
        "TASK_STATE_AUTH_REQUIRED" => RemoteTaskState::AuthRequired,
        "TASK_STATE_COMPLETED" => RemoteTaskState::Completed,
        "TASK_STATE_FAILED" => RemoteTaskState::Failed,
        "TASK_STATE_CANCELED" => RemoteTaskState::Canceled,
        "TASK_STATE_REJECTED" => RemoteTaskState::Rejected,
        _ => {
            return Err(A2aError::Malformed(format!(
                "a task state this host does not know: {}",
                super::card::shown(state, 64)
            )));
        }
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSendResponse {
    #[serde(default)]
    task: Option<WireTask>,
    #[serde(default)]
    message: Option<WireMessage>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireTask {
    id: String,
    #[serde(default)]
    context_id: Option<String>,
    status: WireStatus,
    #[serde(default)]
    artifacts: Vec<WireArtifact>,
}

impl WireTask {
    fn view(self) -> Result<TaskView, A2aError> {
        if self.id.is_empty() {
            return Err(A2aError::Malformed("a task with no identity".into()));
        }
        Ok(TaskView {
            id: self.id,
            context_id: self.context_id.filter(|c| !c.is_empty()),
            state: state_of(&self.status.state)?,
            status_message: self.status.message.map(WireMessage::view).transpose()?,
            artifacts: self
                .artifacts
                .into_iter()
                .map(WireArtifact::view)
                .collect::<Result<_, _>>()?,
        })
    }
}

#[derive(Debug, Deserialize)]
struct WireStatus {
    state: String,
    #[serde(default)]
    message: Option<WireMessage>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMessage {
    #[serde(default)]
    message_id: String,
    #[serde(default)]
    parts: Vec<WirePart>,
}

impl WireMessage {
    fn view(self) -> Result<MessageView, A2aError> {
        Ok(MessageView {
            message_id: self.message_id,
            parts: self
                .parts
                .into_iter()
                .map(WirePart::view)
                .collect::<Result<_, _>>()?,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireArtifact {
    #[serde(default)]
    artifact_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    parts: Vec<WirePart>,
}

impl WireArtifact {
    fn view(self) -> Result<ArtifactView, A2aError> {
        Ok(ArtifactView {
            artifact_id: self.artifact_id,
            name: self.name,
            description: self.description,
            parts: self
                .parts
                .into_iter()
                .map(WirePart::view)
                .collect::<Result<_, _>>()?,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePart {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    raw: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    media_type: Option<String>,
}

impl WirePart {
    /// Exactly one of its four contents (A2A 1.0).
    fn view(self) -> Result<PartView, A2aError> {
        let media_type = self.media_type;
        match (self.text, self.raw, self.url, self.data) {
            (Some(text), None, None, None) => Ok(PartView::Text { text, media_type }),
            (None, Some(raw), None, None) => Ok(PartView::File {
                name: self.filename,
                media_type,
                bytes: decode_base64(&raw)
                    .ok_or_else(|| A2aError::Malformed("a file part that is not base64".into()))?,
            }),
            (None, None, Some(url), None) => Ok(PartView::Link {
                name: self.filename,
                media_type,
                url,
            }),
            (None, None, None, Some(data)) => Ok(PartView::Data { data, media_type }),
            _ => Err(A2aError::Malformed(
                "a part that is not exactly one of text, a file and data".into(),
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireStreamResponse {
    #[serde(default)]
    task: Option<WireTask>,
    #[serde(default)]
    message: Option<WireMessage>,
    #[serde(default)]
    status_update: Option<WireStatusUpdate>,
    #[serde(default)]
    artifact_update: Option<WireArtifactUpdate>,
}

impl WireStreamResponse {
    fn update(self) -> Result<Update, A2aError> {
        match (
            self.task,
            self.message,
            self.status_update,
            self.artifact_update,
        ) {
            (Some(task), None, None, None) => Ok(Update::Task(task.view()?)),
            (None, Some(message), None, None) => Ok(Update::Message(message.view()?)),
            (None, None, Some(status), None) => Ok(Update::Status {
                task_id: status.task_id,
                state: state_of(&status.status.state)?,
                message: status.status.message.map(WireMessage::view).transpose()?,
            }),
            (None, None, None, Some(update)) => Ok(Update::Artifact {
                task_id: update.task_id,
                artifact: update.artifact.view()?,
                append: update.append,
                last_chunk: update.last_chunk,
            }),
            _ => Err(A2aError::Malformed(
                "an update that is not exactly one of A2A's four".into(),
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireStatusUpdate {
    task_id: String,
    status: WireStatus,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireArtifactUpdate {
    task_id: String,
    artifact: WireArtifact,
    #[serde(default)]
    append: bool,
    #[serde(default)]
    last_chunk: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only a failure that may have reached the agent makes a send ambiguous.
    #[test]
    fn only_a_failure_that_may_have_reached_the_agent_is_ambiguous() {
        assert!(A2aError::Lost(String::new()).sent_maybe());
        assert!(A2aError::Malformed(String::new()).sent_maybe());
        assert!(A2aError::Status(502).sent_maybe());
        assert!(A2aError::Status(408).sent_maybe());
        assert!(!A2aError::Status(401).sent_maybe());
        assert!(!A2aError::Status(429).sent_maybe());
        assert!(!A2aError::NotSent(String::new()).sent_maybe());
        assert!(!A2aError::Credential(String::new()).sent_maybe());
        assert!(
            !A2aError::Refused {
                code: -32001,
                message: String::new()
            }
            .sent_maybe()
        );
        assert!(A2aError::from(HttpError::Timeout).sent_maybe());
        assert!(!A2aError::from(HttpError::Connect(String::new())).sent_maybe());
    }

    // Every state A2A 1.0 names but its unspecified one is the domain's, and
    // anything else is not guessed at.
    #[test]
    fn a_task_state_is_converted_at_the_boundary_and_never_guessed() {
        assert_eq!(
            state_of("TASK_STATE_INPUT_REQUIRED").unwrap(),
            RemoteTaskState::InputRequired
        );
        assert_eq!(
            state_of("TASK_STATE_CANCELED").unwrap(),
            RemoteTaskState::Canceled
        );
        for unknown in [
            "TASK_STATE_UNSPECIFIED",
            "input-required",
            "",
            "TASK_STATE_PAUSED",
        ] {
            assert!(matches!(state_of(unknown), Err(A2aError::Malformed(_))));
        }
    }

    #[test]
    fn a_part_is_exactly_one_of_its_contents() {
        let part = |v: Value| serde_json::from_value::<WirePart>(v).unwrap().view();
        assert_eq!(
            part(json!({"text": "hi"})).unwrap(),
            PartView::Text {
                text: "hi".into(),
                media_type: None
            }
        );
        assert_eq!(
            part(json!({"raw": "aGk=", "filename": "a.txt", "mediaType": "text/plain"})).unwrap(),
            PartView::File {
                name: Some("a.txt".into()),
                media_type: Some("text/plain".into()),
                bytes: b"hi".to_vec()
            }
        );
        assert!(part(json!({"text": "hi", "data": 1})).is_err());
        assert!(part(json!({})).is_err());
        assert!(part(json!({"raw": "!!"})).is_err());
    }

    #[test]
    fn an_answer_is_matched_to_its_request() {
        assert_eq!(
            answer_of(json!({"jsonrpc": "2.0", "id": "3", "result": 1}), 3).unwrap(),
            json!(1)
        );
        assert_eq!(
            answer_of(json!({"jsonrpc": "2.0", "id": 3, "result": 1}), 3).unwrap(),
            json!(1)
        );
        assert!(matches!(
            answer_of(json!({"jsonrpc": "2.0", "id": "4", "result": 1}), 3),
            Err(A2aError::Malformed(_))
        ));
        assert_eq!(
            answer_of(
                json!({"jsonrpc": "2.0", "id": "3",
                       "error": {"code": -32001, "message": "Task not found\u{7}"}}),
                3
            ),
            Err(A2aError::Refused {
                code: -32001,
                message: "Task not found".into()
            })
        );
    }
}
