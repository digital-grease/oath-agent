//! The conversation itself: requests both ways over one pair of pipes.
//!
//! One task reads what the program writes and hands each line to whoever waits
//! for it: an answer to the request that asked, a request to [`Worker`], an
//! update to it as well. A request of the program's is answered by a task of
//! its own, since a question may wait hours for its answer while the program
//! says more, and is asked no more once the conversation closes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::sync::oneshot;

use super::question::Question;
use super::wire::{OpenSteps, Step, StepUpdate, TurnUsage, Update};

/// The protocol's version this client speaks.
pub const PROTOCOL_VERSION: u64 = 1;

/// The longest line read. **Provisional**, as an MCP server's: a program's
/// line holds a file at most, and one that never ends is not kept.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// How long the program has to answer what needs no work of it.
/// **Provisional**: the slowest seen, which signs in as it opens a session,
/// takes four seconds.
pub const ANSWER_WAIT: Duration = Duration::from_secs(120);

/// The most requests of the program's answered at once. **Provisional**: it
/// asks one thing at a time, and each of its helpers one.
const MAX_ASKED: usize = 64;

/// The longest words kept of a program's own error.
const MAX_ERROR_CHARS: usize = 500;

/// Why the program did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcpError {
    /// The conversation closed: the program ended, or broke its pipes.
    #[error("the program closed the conversation")]
    Closed,
    /// It did not answer in time.
    #[error("the program did not answer in time")]
    Timeout,
    /// It is not signed in.
    #[error("the program is not signed in")]
    NotSignedIn,
    /// It does not have the conversation it was to take up.
    #[error("the program does not have that conversation")]
    NoSuchConversation,
    /// It refused, in its own words, cut.
    #[error("the program refused: {message} ({code})")]
    Refused {
        /// Its code.
        code: i64,
        /// Its message.
        message: String,
    },
    /// It speaks another version of the protocol.
    #[error("the program speaks version {0} of the protocol, which this host does not")]
    Version(String),
    /// What it said is not the protocol.
    #[error("the program broke the protocol: {0}")]
    Protocol(&'static str),
}

/// What the program says it can do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Abilities {
    /// What it calls itself and its version, if it says.
    pub name: Option<String>,
    /// Its version.
    pub version: Option<String>,
    /// It takes a conversation up again, saying nothing of what was said.
    pub resume: bool,
    /// It takes one up again by saying it all over.
    pub load: bool,
    /// It ends a conversation when told.
    pub close: bool,
    /// Its prompts take pictures.
    pub images: bool,
    /// Its prompts take files.
    pub files: bool,
}

/// One of the settings a conversation has, and what it may be set to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// Its name, to set it by.
    pub id: String,
    /// What it is of: a model, a level of thought, a mode, or its own word.
    pub category: String,
    /// What it is now.
    pub current: String,
    /// What it may be: each by its value and its title.
    pub options: Vec<(String, String)>,
}

/// A conversation, open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The program's identity for it.
    pub conversation_id: String,
    /// Its settings.
    pub settings: Vec<Setting>,
}

/// How a prompt's turn ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The protocol's word for why: `end_turn`, `max_tokens`,
    /// `max_turn_requests`, `refusal` or `cancelled`.
    pub reason: String,
    /// The tokens it says the turn used.
    pub usage: Option<TurnUsage>,
}

/// One part of a prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// Words.
    Text(String),
    /// A picture, as its media type and its bytes in base 64.
    Image {
        /// `image/png` or its like.
        media_type: String,
        /// Base 64.
        data: String,
    },
    /// A file's content, with the name it goes by.
    File {
        /// Its name, as an address.
        uri: String,
        /// Its media type.
        media_type: String,
        /// Its bytes in base 64, or its words where it is text.
        content: Result<String, String>,
    },
}

/// A server of tools offered for one conversation, which the program starts
/// itself, over its standard streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolServer {
    /// Its name.
    pub name: String,
    /// Its program and arguments.
    pub command: Vec<String>,
}

/// A permission the program asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionAsked {
    /// The step it is for.
    pub step: StepUpdate,
    /// The paths the program says the step touches.
    pub paths: Vec<String>,
    /// The step's own arguments, as the program gives them.
    pub input: Value,
}

/// The host's side of a program's work.
#[async_trait]
pub trait Worker: Send + Sync + 'static {
    /// The program said, began or finished something. Called in order, and
    /// never waited on, so it does no work of its own.
    fn told(&self, update: Update, step: Option<Step>);

    /// The program asks something, and waits. `None` declines to answer.
    /// Dropped unfinished when the conversation closes.
    async fn asked(&self, question: Question) -> Option<Value>;

    /// Whether the program may take a step it asks permission for, once.
    async fn permits(&self, asked: PermissionAsked) -> bool;
}

type Waiting = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, AcpError>>>>>;
type Pipe = Arc<tokio::sync::Mutex<Option<Box<dyn AsyncWrite + Send + Unpin>>>>;

/// The host's end of one conversation. Dropped, the reader ends and the
/// program's standard input closes.
pub struct AcpClient {
    waiting: Waiting,
    pipe: Pipe,
    next: AtomicU64,
    reader: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for AcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpClient").finish_non_exhaustive()
    }
}

impl Drop for AcpClient {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

fn lock<T>(held: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn write(pipe: &Pipe, message: &Value) -> Result<(), AcpError> {
    let mut line = serde_json::to_vec(message).map_err(|_| AcpError::Protocol("unwritable"))?;
    line.push(b'\n');
    let mut held = pipe.lock().await;
    let Some(out) = held.as_mut() else {
        return Err(AcpError::Closed);
    };
    if out.write_all(&line).await.is_err() || out.flush().await.is_err() {
        *held = None;
        return Err(AcpError::Closed);
    }
    Ok(())
}

/// The next line, or `None` at the end or past the bound.
async fn next_line(from: &mut (impl AsyncBufRead + Unpin)) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = from.fill_buf().await.ok()?;
        if available.is_empty() {
            return None;
        }
        let end = available.iter().position(|b| *b == b'\n');
        let take = end.map_or(available.len(), |at| at + 1);
        line.extend_from_slice(&available[..take]);
        from.consume(take);
        if line.len() > MAX_LINE_BYTES {
            return None;
        }
        if end.is_some() {
            return Some(line);
        }
    }
}

fn refused(error: &Value) -> AcpError {
    let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
    match code {
        // The protocol's own words for these two.
        -32000 => AcpError::NotSignedIn,
        -32002 => AcpError::NoSuchConversation,
        _ => AcpError::Refused {
            code,
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("it said nothing more")
                .chars()
                .take(MAX_ERROR_CHARS)
                .collect(),
        },
    }
}

impl AcpClient {
    /// Hold a conversation over the program's `output` and `input`, what it
    /// says and asks put to `worker`. Must be called within a Tokio runtime.
    pub fn connect(
        output: impl AsyncRead + Send + Unpin + 'static,
        input: impl AsyncWrite + Send + Unpin + 'static,
        worker: Arc<dyn Worker>,
    ) -> Self {
        let waiting: Waiting = Arc::default();
        let pipe: Pipe = Arc::new(tokio::sync::Mutex::new(Some(Box::new(input))));
        let reader = tokio::spawn(read(
            BufReader::new(output),
            Arc::clone(&waiting),
            Arc::clone(&pipe),
            worker,
        ));
        Self {
            waiting,
            pipe,
            next: AtomicU64::new(1),
            reader,
        }
    }

    async fn call(
        &self,
        method: &str,
        params: Value,
        wait: Option<Duration>,
    ) -> Result<Value, AcpError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (answer, answered) = oneshot::channel();
        lock(&self.waiting).insert(id, answer);
        let sent = write(
            &self.pipe,
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        )
        .await;
        if let Err(error) = sent {
            lock(&self.waiting).remove(&id);
            return Err(error);
        }
        // The reader lets go of every waiter as it ends, and one put there
        // after it had is let go of here.
        if self.reader.is_finished() {
            lock(&self.waiting).remove(&id);
        }
        let answered = async { answered.await.unwrap_or(Err(AcpError::Closed)) };
        match wait {
            Some(wait) => tokio::time::timeout(wait, answered)
                .await
                .unwrap_or_else(|_| {
                    lock(&self.waiting).remove(&id);
                    Err(AcpError::Timeout)
                }),
            None => answered.await,
        }
    }

    /// Agree the protocol, and learn what the program can do. The host offers
    /// it forms for its questions, and neither a terminal nor its files.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`], and [`AcpError::Version`] for a program that
    /// speaks another version.
    pub async fn initialize(&self, host_version: &str) -> Result<Abilities, AcpError> {
        let answer = self
            .call(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "clientInfo": {"name": "oath", "title": "oath", "version": host_version},
                    "clientCapabilities": {"elicitation": {"form": {}}},
                }),
                Some(ANSWER_WAIT),
            )
            .await?;
        let version = answer.get("protocolVersion").cloned().unwrap_or_default();
        if version.as_u64() != Some(PROTOCOL_VERSION) {
            return Err(AcpError::Version(
                version.to_string().chars().take(32).collect(),
            ));
        }
        let can = answer.get("agentCapabilities").cloned().unwrap_or_default();
        let session = can.get("sessionCapabilities").cloned().unwrap_or_default();
        let prompt = can.get("promptCapabilities").cloned().unwrap_or_default();
        let has = |of: &Value, name: &str| {
            of.get(name)
                .is_some_and(|value| value.as_bool().unwrap_or(!value.is_null()))
        };
        let info = |name: &str| {
            answer
                .get("agentInfo")
                .and_then(|info| info.get(name))
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        Ok(Abilities {
            name: info("name"),
            version: info("version"),
            resume: has(&session, "resume"),
            load: has(&can, "loadSession"),
            close: has(&session, "close"),
            images: has(&prompt, "image"),
            files: has(&prompt, "embeddedContext"),
        })
    }

    /// Open a conversation in the folder `cwd`, with `servers` offered to it.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`].
    pub async fn open(&self, cwd: &str, servers: &[ToolServer]) -> Result<Opened, AcpError> {
        let answer = self
            .call(
                "session/new",
                session(cwd, servers, None),
                Some(ANSWER_WAIT),
            )
            .await?;
        let id = answer
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or(AcpError::Protocol("a conversation with no identity"))?;
        Ok(Opened {
            conversation_id: id.to_owned(),
            settings: settings(&answer),
        })
    }

    /// Take the conversation `conversation_id` up again, by the way
    /// `abilities` says the program has.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`], and [`AcpError::NoSuchConversation`] for a
    /// program that has neither way or no longer has it.
    pub async fn take_up(
        &self,
        abilities: &Abilities,
        conversation_id: &str,
        cwd: &str,
        servers: &[ToolServer],
    ) -> Result<Opened, AcpError> {
        let method = match (abilities.resume, abilities.load) {
            (true, _) => "session/resume",
            (false, true) => "session/load",
            (false, false) => return Err(AcpError::NoSuchConversation),
        };
        let answer = self
            .call(
                method,
                session(cwd, servers, Some(conversation_id)),
                Some(ANSWER_WAIT),
            )
            .await?;
        Ok(Opened {
            conversation_id: conversation_id.to_owned(),
            settings: settings(&answer),
        })
    }

    /// Set one of a conversation's settings, and return them all as they then
    /// are.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`].
    pub async fn set(
        &self,
        conversation_id: &str,
        setting: &str,
        value: &str,
    ) -> Result<Vec<Setting>, AcpError> {
        self.call(
            "session/set_config_option",
            json!({"sessionId": conversation_id, "configId": setting, "value": value}),
            Some(ANSWER_WAIT),
        )
        .await
        .map(|answer| settings(&answer))
    }

    /// Say something, and wait for as long as the turn it starts takes.
    /// Another prompt meanwhile tells the program more: it may end the first
    /// at once and answer both in the second.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`].
    pub async fn prompt(
        &self,
        conversation_id: &str,
        blocks: &[Block],
    ) -> Result<Stopped, AcpError> {
        let prompt: Vec<Value> = blocks.iter().map(Block::to_wire).collect();
        let answer = self
            .call(
                "session/prompt",
                json!({"sessionId": conversation_id, "prompt": prompt}),
                None,
            )
            .await?;
        Ok(Stopped {
            reason: answer
                .get("stopReason")
                .and_then(Value::as_str)
                .ok_or(AcpError::Protocol("a turn that ended for no reason"))?
                .to_owned(),
            usage: answer.get("usage").and_then(TurnUsage::read),
        })
    }

    /// Ask the program to stop the turn it is in. The prompt that started it
    /// then ends, `cancelled`.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError::Closed`].
    pub async fn cancel(&self, conversation_id: &str) -> Result<(), AcpError> {
        write(
            &self.pipe,
            &json!({"jsonrpc": "2.0", "method": "session/cancel",
                    "params": {"sessionId": conversation_id}}),
        )
        .await
    }

    /// End the conversation so that it is saved: told to where the program
    /// can be, and its standard input closed.
    pub async fn close(&self, abilities: &Abilities, conversation_id: &str) {
        if abilities.close {
            let closing = self.call(
                "session/close",
                json!({"sessionId": conversation_id}),
                Some(Duration::from_secs(10)),
            );
            if let Err(error) = closing.await {
                tracing::debug!(%error, "a program did not say it closed its conversation");
            }
        }
        *self.pipe.lock().await = None;
    }
}

impl Block {
    /// A picture of `bytes`.
    #[must_use]
    pub fn image(media_type: impl Into<String>, bytes: &[u8]) -> Self {
        Self::Image {
            media_type: media_type.into(),
            data: crate::encoding::encode_base64(bytes),
        }
    }

    /// A file of `bytes`, its words as they are where it is text.
    #[must_use]
    pub fn file(uri: impl Into<String>, media_type: impl Into<String>, bytes: &[u8]) -> Self {
        let media_type = media_type.into();
        let content = match std::str::from_utf8(bytes) {
            Ok(text) if media_type.starts_with("text/") => Err(text.to_owned()),
            _ => Ok(crate::encoding::encode_base64(bytes)),
        };
        Self::File {
            uri: uri.into(),
            media_type,
            content,
        }
    }

    fn to_wire(&self) -> Value {
        match self {
            Self::Text(text) => json!({"type": "text", "text": text}),
            Self::Image { media_type, data } => {
                json!({"type": "image", "mimeType": media_type, "data": data})
            }
            Self::File {
                uri,
                media_type,
                content,
            } => {
                let mut resource = json!({"uri": uri, "mimeType": media_type});
                match content {
                    Ok(blob) => resource["blob"] = json!(blob),
                    Err(text) => resource["text"] = json!(text),
                }
                json!({"type": "resource", "resource": resource})
            }
        }
    }
}

fn session(cwd: &str, servers: &[ToolServer], conversation: Option<&str>) -> Value {
    let servers: Vec<Value> = servers
        .iter()
        .filter_map(|server| {
            let (program, args) = server.command.split_first()?;
            Some(json!({"name": server.name, "command": program, "args": args, "env": []}))
        })
        .collect();
    let mut params = json!({"cwd": cwd, "mcpServers": servers});
    if let Some(id) = conversation {
        params["sessionId"] = json!(id);
    }
    params
}

fn settings(answer: &Value) -> Vec<Setting> {
    let text = |of: &Value, name: &str| of.get(name).and_then(Value::as_str).map(str::to_owned);
    answer
        .get("configOptions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|option| {
            let id = text(option, "id")?;
            Some(Setting {
                category: text(option, "category").unwrap_or_else(|| id.clone()),
                current: text(option, "currentValue")?,
                options: option
                    .get("options")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|choice| {
                        let value = text(choice, "value")?;
                        Some((value.clone(), text(choice, "name").unwrap_or(value)))
                    })
                    .collect(),
                id,
            })
        })
        .collect()
}

async fn read(
    mut from: BufReader<impl AsyncRead + Unpin>,
    waiting: Waiting,
    pipe: Pipe,
    worker: Arc<dyn Worker>,
) {
    let mut open = OpenSteps::default();
    // Dropped as this ends, which ends every question still waiting.
    let mut asked = tokio::task::JoinSet::new();
    while let Some(line) = next_line(&mut from).await {
        while asked.try_join_next().is_some() {}
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            // A program may print before it speaks; nothing is read of it.
            continue;
        };
        let params = message.get("params").cloned().unwrap_or_default();
        match (
            message.get("method").and_then(Value::as_str),
            message.get("id"),
        ) {
            (None, Some(id)) => {
                let Some(waiter) = id.as_u64().and_then(|id| lock(&waiting).remove(&id)) else {
                    continue;
                };
                let _ = waiter.send(match message.get("error") {
                    Some(error) => Err(refused(error)),
                    None => Ok(message.get("result").cloned().unwrap_or_default()),
                });
            }
            (Some("session/update"), None) => {
                let Some(update) = params.get("update").and_then(Update::read) else {
                    continue;
                };
                let step = match &update {
                    Update::Step(step) => Some(open.take(step.clone())),
                    _ => None,
                };
                worker.told(update, step);
            }
            (Some(method), Some(id)) => {
                let (id, method) = (id.clone(), method.to_owned());
                let (pipe, worker) = (Arc::clone(&pipe), Arc::clone(&worker));
                if asked.len() >= MAX_ASKED {
                    let _ = write(&pipe, &no_such_method(&id, "too much is asked at once")).await;
                    continue;
                }
                asked.spawn(async move {
                    let answer = answer(&id, &method, &params, worker.as_ref()).await;
                    let _ = write(&pipe, &answer).await;
                });
            }
            _ => {}
        }
    }
    // Nothing more is said, so nobody is left waiting for it.
    *pipe.lock().await = None;
    for (_, waiter) in lock(&waiting).drain() {
        let _ = waiter.send(Err(AcpError::Closed));
    }
}

fn no_such_method(id: &Value, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": message}})
}

/// The answer to something the program asks.
async fn answer(id: &Value, method: &str, params: &Value, worker: &dyn Worker) -> Value {
    let result = match method {
        "elicitation/create" => {
            // Only a form: the host sends nobody to an address a program
            // names.
            let form = params.get("mode").and_then(Value::as_str).unwrap_or("form") == "form";
            let filled = if form {
                let message = params.get("message").and_then(Value::as_str).unwrap_or("");
                let schema = params.get("requestedSchema").cloned().unwrap_or_default();
                worker.asked(Question::read(message, &schema)).await
            } else {
                None
            };
            match filled {
                Some(content) => json!({"action": "accept", "content": content}),
                None => json!({"action": "decline"}),
            }
        }
        "session/request_permission" => {
            let call = params.get("toolCall").cloned().unwrap_or_default();
            let permits = match StepUpdate::read(&call) {
                Some(step) => {
                    let paths = call
                        .get("locations")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|place| place.get("path")?.as_str().map(str::to_owned))
                        .collect();
                    let input = call.get("rawInput").cloned().unwrap_or_default();
                    worker.permits(PermissionAsked { step, paths, input }).await
                }
                // A step with no identity is nothing that can be judged.
                None => false,
            };
            let wanted = if permits { "allow_once" } else { "reject_once" };
            // Never one it would remember: each step is judged as it comes.
            let chosen = params
                .get("options")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|option| option.get("kind").and_then(Value::as_str) == Some(wanted))
                .and_then(|option| option.get("optionId"));
            match chosen {
                Some(option) => json!({"outcome": {"outcome": "selected", "optionId": option}}),
                None => json!({"outcome": {"outcome": "cancelled"}}),
            }
        }
        _ => return no_such_method(id, "this client offers no such method"),
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf, split};

    /// What the host's side heard and how it answers.
    #[derive(Default)]
    struct Heard {
        told: Mutex<Vec<(Update, Option<Step>)>>,
        permitted: Mutex<Vec<PermissionAsked>>,
        answer: Option<&'static str>,
        /// Questions wait for this, where one is held.
        until: Option<Arc<tokio::sync::Notify>>,
    }

    #[async_trait]
    impl Worker for Heard {
        fn told(&self, update: Update, step: Option<Step>) {
            lock(&self.told).push((update, step));
        }
        async fn asked(&self, question: Question) -> Option<Value> {
            if let Some(until) = &self.until {
                until.notified().await;
            }
            self.answer.and_then(|answer| question.fill(answer).ok())
        }
        async fn permits(&self, asked: PermissionAsked) -> bool {
            let fine = asked.paths.iter().all(|p| p.starts_with("/workspace/"));
            lock(&self.permitted).push(asked);
            fine
        }
    }

    /// The program's side: what it reads, and what it says.
    struct Program {
        from: BufReader<ReadHalf<DuplexStream>>,
        to: WriteHalf<DuplexStream>,
    }

    impl Program {
        async fn hears(&mut self) -> Value {
            serde_json::from_slice(&next_line(&mut self.from).await.expect("a line")).unwrap()
        }
        async fn says(&mut self, message: Value) {
            let mut line = message.to_string().into_bytes();
            line.push(b'\n');
            self.to.write_all(&line).await.unwrap();
        }
        async fn answers(&mut self, method: &str, result: Value) -> Value {
            let asked = self.hears().await;
            assert_eq!(asked["method"], method);
            self.says(json!({"jsonrpc": "2.0", "id": asked["id"], "result": result}))
                .await;
            asked["params"].clone()
        }
    }

    fn pair(heard: Heard) -> (Arc<AcpClient>, Program, Arc<Heard>) {
        let (host, program) = tokio::io::duplex(1 << 16);
        let (output, input) = split(host);
        let (from, to) = split(program);
        let heard = Arc::new(heard);
        let client = AcpClient::connect(output, input, Arc::clone(&heard) as Arc<dyn Worker>);
        (
            Arc::new(client),
            Program {
                from: BufReader::new(from),
                to,
            },
            heard,
        )
    }

    #[tokio::test]
    async fn a_program_is_asked_what_it_can_do_and_nothing_is_assumed() {
        let (client, mut program, _) = pair(Heard::default());
        let asking = Arc::clone(&client);
        let asked = tokio::spawn(async move { asking.initialize("1.2.3").await });
        let offered = program
            .answers(
                "initialize",
                json!({"protocolVersion": 1,
                       "agentInfo": {"name": "Antigravity ACP Server", "version": "1.6.4"},
                       "agentCapabilities": {"loadSession": true,
                           "promptCapabilities": {"image": true, "embeddedContext": false},
                           "sessionCapabilities": {"resume": {}, "close": null}}}),
            )
            .await;
        assert_eq!(
            offered["clientCapabilities"],
            json!({"elicitation": {"form": {}}}),
            "no terminal and no files of the host's"
        );
        assert_eq!(
            asked.await.unwrap().unwrap(),
            Abilities {
                name: Some("Antigravity ACP Server".into()),
                version: Some("1.6.4".into()),
                resume: true,
                load: true,
                close: false,
                images: true,
                files: false,
            }
        );

        let asking = Arc::clone(&client);
        let asked = tokio::spawn(async move { asking.initialize("1.2.3").await });
        program
            .answers("initialize", json!({"protocolVersion": 2}))
            .await;
        assert_eq!(asked.await.unwrap(), Err(AcpError::Version("2".into())));
    }

    #[tokio::test]
    async fn a_question_waits_while_the_program_says_more_and_is_answered_as_a_form() {
        let until = Arc::new(tokio::sync::Notify::new());
        let (client, mut program, heard) = pair(Heard {
            answer: Some("green"),
            until: Some(Arc::clone(&until)),
            ..Heard::default()
        });
        let asking = Arc::clone(&client);
        let turn =
            tokio::spawn(async move { asking.prompt("s", &[Block::Text("go".into())]).await });
        let prompted = program.hears().await;
        assert_eq!(
            prompted["params"]["prompt"],
            json!([{"type": "text", "text": "go"}])
        );
        program
            .says(
                json!({"jsonrpc": "2.0", "id": "their-1", "method": "elicitation/create",
                "params": {"mode": "form", "message": "?", "requestedSchema": {"type": "object",
                    "properties": {"q1": {"type": "string", "title": "Which?", "oneOf": [
                        {"const": "1", "title": "red"}, {"const": "2", "title": "green"}]}}}}}),
            )
            .await;
        program
            .says(json!({"jsonrpc": "2.0", "method": "session/update", "params": {"update":
                {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Hm"}}}}))
            .await;
        while lock(&heard.told).is_empty() {
            tokio::task::yield_now().await;
        }
        until.notify_one();
        let answered = program.hears().await;
        assert_eq!(answered["id"], "their-1");
        assert_eq!(
            answered["result"],
            json!({"action": "accept", "content": {"q1": "2"}})
        );
        program
            .says(json!({"jsonrpc": "2.0", "id": prompted["id"], "result":
                {"stopReason": "end_turn", "usage": {"inputTokens": 7, "outputTokens": 3}}}))
            .await;
        assert_eq!(
            turn.await.unwrap().unwrap(),
            Stopped {
                reason: "end_turn".into(),
                usage: Some(TurnUsage {
                    input: 7,
                    cached: 0,
                    output: 3
                }),
            }
        );
    }

    #[tokio::test]
    async fn a_permission_is_given_once_or_refused_and_never_remembered() {
        let (_client, mut program, heard) = pair(Heard::default());
        let options = json!([
            {"optionId": "always", "kind": "allow_always"}, {"optionId": "yes", "kind": "allow_once"},
            {"optionId": "no", "kind": "reject_once"}, {"optionId": "never", "kind": "reject_always"}]);
        for (path, chosen) in [("/workspace/calc.py", "yes"), ("/home/agent/.bashrc", "no")] {
            program
                .says(json!({"jsonrpc": "2.0", "id": 9, "method": "session/request_permission",
                    "params": {"options": options, "toolCall": {"toolCallId": "1", "title": "Edit",
                        "kind": "edit", "locations": [{"path": path}], "rawInput": {"Path": path}}}}))
                .await;
            assert_eq!(
                program.hears().await["result"]["outcome"],
                json!({"outcome": "selected", "optionId": chosen}),
                "{path}"
            );
        }
        assert_eq!(lock(&heard.permitted).len(), 2);
        // With no way to say it once, it is not said at all.
        program
            .says(
                json!({"jsonrpc": "2.0", "id": 9, "method": "session/request_permission",
                "params": {"options": [{"optionId": "always", "kind": "allow_always"}],
                           "toolCall": {"toolCallId": "1"}}}),
            )
            .await;
        assert_eq!(
            program.hears().await["result"]["outcome"],
            json!({"outcome": "cancelled"})
        );
    }

    #[tokio::test]
    async fn the_hosts_terminal_and_files_are_never_the_programs_and_no_address_is_opened() {
        let (_client, mut program, _) = pair(Heard {
            answer: Some("yes"),
            ..Heard::default()
        });
        for method in ["terminal/create", "fs/read_text_file", "fs/write_text_file"] {
            program
                .says(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}))
                .await;
            assert_eq!(program.hears().await["error"]["code"], -32601, "{method}");
        }
        program
            .says(
                json!({"jsonrpc": "2.0", "id": 2, "method": "elicitation/create",
                "params": {"mode": "url", "url": "https://example.com", "message": "sign in"}}),
            )
            .await;
        assert_eq!(
            program.hears().await["result"],
            json!({"action": "decline"})
        );
    }

    #[tokio::test]
    async fn a_program_that_ends_leaves_nobody_waiting() {
        let (client, mut program, _) = pair(Heard::default());
        let asking = Arc::clone(&client);
        let turn = tokio::spawn(async move { asking.prompt("s", &[]).await });
        program.hears().await;
        drop(program);
        assert_eq!(turn.await.unwrap(), Err(AcpError::Closed));
        assert_eq!(client.prompt("s", &[]).await, Err(AcpError::Closed));
        assert_eq!(client.cancel("s").await, Err(AcpError::Closed));
    }

    #[tokio::test]
    async fn a_conversation_is_taken_up_by_the_way_the_program_has() {
        let (client, mut program, _) = pair(Heard::default());
        let servers = [ToolServer {
            name: "oath".into(),
            command: vec!["/run/oath/tools".into(), "serve".into()],
        }];
        for (resume, load, method) in [
            (true, true, "session/resume"),
            (false, true, "session/load"),
        ] {
            let abilities = Abilities {
                resume,
                load,
                ..Abilities::default()
            };
            let (asking, servers) = (Arc::clone(&client), servers.clone());
            let taken = tokio::spawn(async move {
                asking
                    .take_up(&abilities, "c1", "/workspace", &servers)
                    .await
            });
            let sent = program
                .answers(
                    method,
                    json!({"configOptions": [{"id": "model", "category": "model",
                        "currentValue": "gemini-4-neon", "options":
                            [{"value": "gemini-4-neon", "name": "Gemini Neon"}]}]}),
                )
                .await;
            assert_eq!(sent["sessionId"], "c1");
            assert_eq!(
                sent["mcpServers"],
                json!([{"name": "oath", "command": "/run/oath/tools", "args": ["serve"], "env": []}])
            );
            let opened = taken.await.unwrap().unwrap();
            assert_eq!(opened.settings[0].current, "gemini-4-neon");
        }
        assert_eq!(
            client
                .take_up(&Abilities::default(), "c1", "/workspace", &[])
                .await,
            Err(AcpError::NoSuchConversation)
        );
    }

    #[tokio::test]
    async fn a_refusal_is_told_apart_and_its_words_are_cut() {
        let (client, mut program, _) = pair(Heard::default());
        for (code, expected) in [
            (-32000, AcpError::NotSignedIn),
            (-32002, AcpError::NoSuchConversation),
            (
                -32603,
                AcpError::Refused {
                    code: -32603,
                    message: "x".repeat(500),
                },
            ),
        ] {
            let asking = Arc::clone(&client);
            let opened = tokio::spawn(async move { asking.open("/workspace", &[]).await });
            let asked = program.hears().await;
            program
                .says(json!({"jsonrpc": "2.0", "id": asked["id"],
                             "error": {"code": code, "message": "x".repeat(9_000)}}))
                .await;
            assert_eq!(opened.await.unwrap(), Err(expected));
        }
    }
}
