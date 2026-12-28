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
use tokio::sync::{mpsc, oneshot, watch};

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
    /// The ways it says its person signs in to it.
    pub sign_ins: Vec<SignInMethod>,
    /// It ends its sign-in with its vendor when told.
    pub logout: bool,
}

/// A way a program says its person signs in to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInMethod {
    /// Its name, to ask for it by.
    pub id: String,
    /// What a person is told it is.
    pub name: String,
    /// For one made at a terminal, what the program is started with there;
    /// `None` for one the program sees to itself once asked.
    pub terminal: Option<StartedWith>,
}

/// What a program is started with beside its own command: more arguments, and
/// variables by name and value.
pub type StartedWith = (Vec<String>, Vec<(String, String)>);

impl SignInMethod {
    fn read(method: &Value) -> Option<Self> {
        let text = |name: &str| Some(method.get(name)?.as_str()?.to_owned());
        let terminal = match method.get("type").and_then(Value::as_str) {
            None | Some("agent") => None,
            Some("terminal") => Some((
                method
                    .get("args")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|word| word.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?,
                method
                    .get("env")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .map(|(name, value)| {
                        let plain = !name.is_empty()
                            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                        plain.then_some((name.clone(), value.as_str()?.to_owned()))
                    })
                    .collect::<Option<Vec<_>>>()?,
            )),
            // One of a kind this host does not know is not offered.
            Some(_) => return None,
        };
        let id = text("id").filter(|id| !id.is_empty())?;
        Some(Self {
            name: text("name").unwrap_or_else(|| id.clone()),
            id,
            terminal,
        })
    }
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

/// What the host offers a program besides its questions' forms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientOffers {
    /// Terminals, whose commands the host runs.
    pub terminal: bool,
}

/// A command a program asks to have run at a terminal of the host's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TerminalCommand {
    /// The program, or, given nothing, a shell's line.
    pub program: String,
    /// What it is given.
    pub args: Vec<String>,
    /// Variables it is started with besides.
    pub env: Vec<(String, String)>,
    /// The folder it runs in, absolute.
    pub folder: Option<String>,
    /// The most bytes of what it prints to keep, the last of them.
    pub limit: Option<usize>,
}

/// What a program asks of the host's terminals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalAsked {
    /// Run a command, and go on.
    Create(TerminalCommand),
    /// What one has shown.
    Output(String),
    /// Wait until one's command ends.
    WaitForExit(String),
    /// End one's command, and keep the terminal.
    Kill(String),
    /// Let one go, its command ended with it.
    Release(String),
}

/// How a terminal's command ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exited {
    /// Its exit code, where it exited by itself.
    pub code: Option<i32>,
    /// The signal that ended it, where one did.
    pub signal: Option<String>,
}

/// The host's answer to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalAnswer {
    /// The terminal, by a name of the host's.
    Created(String),
    /// What it has shown.
    Shown {
        /// The last of it.
        output: String,
        /// Whether what came before was left out.
        truncated: bool,
        /// How its command ended, if it has.
        exited: Option<Exited>,
    },
    /// How its command ended.
    Exited(Exited),
    /// Done.
    Done,
}

impl TerminalAsked {
    fn read(method: &str, params: &Value) -> Result<Self, &'static str> {
        let text = |name: &str| params.get(name)?.as_str().map(str::to_owned);
        if method == "terminal/create" {
            let words = |name: &str| match params.get(name) {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(list) => list
                    .as_array()?
                    .iter()
                    .map(|word| word.as_str().map(str::to_owned))
                    .collect(),
            };
            let mut env = Vec::new();
            for variable in params
                .get("env")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let of = |name: &str| variable.get(name)?.as_str().map(str::to_owned);
                let (Some(name), Some(value)) = (of("name"), of("value")) else {
                    return Err("a variable has a name and a value");
                };
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err("a variable is named by letters, digits and underscores");
                }
                env.push((name, value));
            }
            return Ok(Self::Create(TerminalCommand {
                program: text("command")
                    .filter(|command| !command.trim().is_empty())
                    .ok_or("a terminal is asked for with its `command`")?,
                args: words("args").ok_or("`args` is a list of strings")?,
                env,
                folder: text("cwd"),
                limit: params
                    .get("outputByteLimit")
                    .and_then(Value::as_u64)
                    .and_then(|limit| usize::try_from(limit).ok()),
            }));
        }
        let id = text("terminalId").ok_or("a terminal is named by its `terminalId`")?;
        match method {
            "terminal/output" => Ok(Self::Output(id)),
            "terminal/wait_for_exit" => Ok(Self::WaitForExit(id)),
            "terminal/kill" => Ok(Self::Kill(id)),
            "terminal/release" => Ok(Self::Release(id)),
            _ => Err("this client offers no such method"),
        }
    }
}

impl TerminalAnswer {
    fn written(self) -> Value {
        let ended = |exited: Exited| json!({"exitCode": exited.code, "signal": exited.signal});
        match self {
            Self::Created(id) => json!({"terminalId": id}),
            Self::Shown {
                output,
                truncated,
                exited,
            } => {
                let mut shown = json!({"output": output, "truncated": truncated});
                if let Some(exited) = exited {
                    shown["exitStatus"] = ended(exited);
                }
                shown
            }
            Self::Exited(exited) => ended(exited),
            Self::Done => json!({}),
        }
    }
}

/// One part of a prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// Words.
    Text(String),
    /// A picture, as its media type and its bytes in base 64.
    Image {
        /// Its name, as an address.
        uri: String,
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

    /// Whether it was offered the host's terminals ([`ClientOffers`]): one that
    /// asks for one all the same is told there is no such thing.
    fn has_terminals(&self) -> bool {
        false
    }

    /// Do what the program asks of a terminal of the host's.
    async fn terminal(&self, _asked: TerminalAsked) -> Result<TerminalAnswer, String> {
        Err("this client offers no terminal".to_owned())
    }
}

type Waiting = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, AcpError>>>>>;
type Answered = oneshot::Receiver<Result<Value, AcpError>>;
/// What is still to be written to the program, in the order it was said; `None`
/// once nothing more is.
type Pipe = Arc<Mutex<Option<Out>>>;

/// What is said to the program: each line, in the order said, and how many it
/// has yet to take.
struct Out {
    lines: mpsc::UnboundedSender<Vec<u8>>,
    untaken: Arc<watch::Sender<usize>>,
}

/// The most lines written for a program and not yet taken by it before nothing
/// more it says is read. **Provisional**: one that reads its input takes each as
/// it comes.
const MAX_UNTAKEN: usize = 256;

/// The host's end of one conversation. Dropped, the reader ends and the
/// program's standard input closes.
pub struct AcpClient {
    waiting: Waiting,
    pipe: Pipe,
    next: AtomicU64,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for AcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpClient").finish_non_exhaustive()
    }
}

impl Drop for AcpClient {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

fn lock<T>(held: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Say `message`, after all that was said before it: in order whether or not the
/// program is reading, so that what stops a turn never overtakes what began it.
fn write(pipe: &Pipe, message: &Value) -> Result<(), AcpError> {
    let mut line = serde_json::to_vec(message).map_err(|_| AcpError::Protocol("unwritable"))?;
    line.push(b'\n');
    let pipe = lock(pipe);
    let out = pipe.as_ref().ok_or(AcpError::Closed)?;
    out.untaken.send_modify(|untaken| *untaken += 1);
    out.lines.send(line).map_err(|_| AcpError::Closed)
}

/// Write each line to the program until there are no more, or it takes none.
async fn write_out(
    mut out: impl AsyncWrite + Unpin,
    mut lines: mpsc::UnboundedReceiver<Vec<u8>>,
    untaken: Arc<watch::Sender<usize>>,
) {
    while let Some(line) = lines.recv().await {
        if out.write_all(&line).await.is_err() || out.flush().await.is_err() {
            return;
        }
        untaken.send_modify(|untaken| *untaken -= 1);
    }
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

pub(super) fn refused(error: &Value) -> AcpError {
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
        let (out, lines) = mpsc::unbounded_channel();
        let (untaken, taken) = watch::channel(0);
        let untaken = Arc::new(untaken);
        let pipe: Pipe = Arc::new(Mutex::new(Some(Out {
            lines: out,
            untaken: Arc::clone(&untaken),
        })));
        let writer = tokio::spawn(write_out(input, lines, untaken));
        let reader = tokio::spawn(read(
            BufReader::new(output),
            Arc::clone(&waiting),
            Arc::clone(&pipe),
            worker,
            taken,
        ));
        Self {
            waiting,
            pipe,
            next: AtomicU64::new(1),
            reader,
            writer,
        }
    }

    /// Say one request, and return what its answer comes by.
    fn ask(&self, method: &str, params: Value) -> Result<(u64, Answered), AcpError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (answer, answered) = oneshot::channel();
        lock(&self.waiting).insert(id, answer);
        let sent = write(
            &self.pipe,
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        );
        if let Err(error) = sent {
            lock(&self.waiting).remove(&id);
            return Err(error);
        }
        // The reader lets go of every waiter as it ends, and one put there
        // after it had is let go of here.
        if self.reader.is_finished() {
            lock(&self.waiting).remove(&id);
        }
        Ok((id, answered))
    }

    async fn call(
        &self,
        method: &str,
        params: Value,
        wait: Option<Duration>,
    ) -> Result<Value, AcpError> {
        let (id, answered) = self.ask(method, params)?;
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
    /// it forms and pages for its questions and `offers`, and never its files: the
    /// program's own file tools act on the very files its commands do.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`], and [`AcpError::Version`] for a program that
    /// speaks another version.
    pub async fn initialize(
        &self,
        host_version: &str,
        offers: ClientOffers,
    ) -> Result<Abilities, AcpError> {
        let mut can = json!({"elicitation": {"form": {}, "url": {}}});
        if offers.terminal {
            can["terminal"] = json!(true);
        }
        let answer = self
            .call(
                "initialize",
                introduction(host_version, &can),
                Some(ANSWER_WAIT),
            )
            .await?;
        abilities(&answer)
    }

    /// Tell the program how its person is signed in, by `method`, one it sees to
    /// itself: a key it was started with, or a sign-in it was started from.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError`].
    pub async fn authenticate(&self, method: &str) -> Result<(), AcpError> {
        self.call(
            "authenticate",
            json!({"methodId": method}),
            Some(ANSWER_WAIT),
        )
        .await
        .map(|_| ())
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

    /// Say something at once, and return what waits for as long as the turn it
    /// starts takes, or why it could not be said. Another prompt meanwhile tells
    /// the program more: it may end the first at once and answer both in the
    /// second.
    pub fn prompt(
        &self,
        conversation_id: &str,
        blocks: &[Block],
    ) -> impl Future<Output = Result<Stopped, AcpError>> + Send + 'static {
        let prompt: Vec<Value> = blocks.iter().map(Block::to_wire).collect();
        let asked = self.ask(
            "session/prompt",
            json!({"sessionId": conversation_id, "prompt": prompt}),
        );
        async move {
            let answer = asked?.1.await.unwrap_or(Err(AcpError::Closed))?;
            Ok(Stopped {
                reason: answer
                    .get("stopReason")
                    .and_then(Value::as_str)
                    .ok_or(AcpError::Protocol("a turn that ended for no reason"))?
                    .to_owned(),
                usage: answer.get("usage").and_then(TurnUsage::read),
            })
        }
    }

    /// Ask the program to stop the turn it is in. The prompt that started it
    /// then ends, `cancelled`.
    ///
    /// # Errors
    ///
    /// Returns [`AcpError::Closed`].
    pub fn cancel(&self, conversation_id: &str) -> Result<(), AcpError> {
        write(
            &self.pipe,
            &json!({"jsonrpc": "2.0", "method": "session/cancel",
                    "params": {"sessionId": conversation_id}}),
        )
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
        *lock(&self.pipe) = None;
    }
}

impl Block {
    /// A picture of `bytes`, called `uri`.
    #[must_use]
    pub fn image(uri: impl Into<String>, media_type: impl Into<String>, bytes: &[u8]) -> Self {
        Self::Image {
            uri: uri.into(),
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

    /// The same for a program that takes pictures where `images` says so and
    /// files where `files` does: what it does not take is told it in words, the
    /// words of a file as they are and anything else by its name.
    #[must_use]
    pub fn within(self, images: bool, files: bool) -> Self {
        match self {
            Self::Image { uri, .. } if !images => {
                Self::Text(format!("(a picture you cannot be shown here: {uri})"))
            }
            Self::File { uri, content, .. } if !files => Self::Text(match content {
                Err(text) => format!("{uri}:\n\n{text}"),
                Ok(_) => format!("(a file you cannot be given here: {uri})"),
            }),
            taken => taken,
        }
    }

    fn to_wire(&self) -> Value {
        match self {
            Self::Text(text) => json!({"type": "text", "text": text}),
            Self::Image {
                uri,
                media_type,
                data,
            } => json!({"type": "image", "mimeType": media_type, "data": data, "uri": uri}),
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

pub(super) fn session(cwd: &str, servers: &[ToolServer], conversation: Option<&str>) -> Value {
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

pub(super) fn settings(answer: &Value) -> Vec<Setting> {
    fn values(of: &Value) -> impl Iterator<Item = &Value> {
        of.get("options")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    }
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
                // One list of them, or lists in groups.
                options: values(option)
                    .flat_map(|choice| std::iter::once(choice).chain(values(choice)))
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
    mut taken: watch::Receiver<usize>,
) {
    let mut open = OpenSteps::default();
    // Dropped as this ends, which ends every question still waiting.
    let mut asked = tokio::task::JoinSet::new();
    while let Some(line) = next_line(&mut from).await {
        while asked.try_join_next().is_some() {}
        // One that asks without end and takes no answer is not heard either,
        // so what is held for it is bounded.
        let _ = taken.wait_for(|untaken| *untaken <= MAX_UNTAKEN).await;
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
                    let _ = write(&pipe, &no_such_method(&id, "too much is asked at once"));
                    continue;
                }
                asked.spawn(async move {
                    let answer = answer(&id, &method, &params, worker.as_ref()).await;
                    let _ = write(&pipe, &answer);
                });
            }
            _ => {}
        }
    }
    // Nothing more is said, so nobody is left waiting for it.
    *lock(&pipe) = None;
    for (_, waiter) in lock(&waiting).drain() {
        let _ = waiter.send(Err(AcpError::Closed));
    }
}

/// What a client says of itself as it agrees the protocol, able to do `can`.
pub(super) fn introduction(host_version: &str, can: &Value) -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "clientInfo": {"name": "oath", "title": "oath", "version": host_version},
        "clientCapabilities": can,
    })
}

/// What `answer`, a program's to that, says it can do.
pub(super) fn abilities(answer: &Value) -> Result<Abilities, AcpError> {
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
        sign_ins: answer
            .get("authMethods")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(SignInMethod::read)
            .collect(),
        logout: can.get("auth").is_some_and(|auth| has(auth, "logout")),
    })
}

pub(super) fn no_such_method(id: &Value, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": message}})
}

/// The answer to something the program asks.
async fn answer(id: &Value, method: &str, params: &Value, worker: &dyn Worker) -> Value {
    let result = match method {
        "elicitation/create" => {
            let said = |name: &str| params.get(name).and_then(Value::as_str);
            let message = said("message").unwrap_or("");
            let filled = match said("mode").unwrap_or("form") {
                "form" => {
                    let schema = params.get("requestedSchema").cloned().unwrap_or_default();
                    worker.asked(Question::read(message, &schema)).await
                }
                // Put to whoever answers it, who opens it or does not: the host
                // sends nobody to an address a program names.
                "url" => {
                    let opened = match Question::page(message, said("url").unwrap_or("")) {
                        Some(page) => worker.asked(page).await,
                        None => None,
                    };
                    return json!({"jsonrpc": "2.0", "id": id, "result": {"action": match opened {
                        Some(answer) if Question::opened(&answer) => "accept",
                        _ => "decline",
                    }}});
                }
                _ => None,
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
        terminal if terminal.starts_with("terminal/") && worker.has_terminals() => {
            let done = match TerminalAsked::read(method, params) {
                Ok(asked) => worker.terminal(asked).await,
                Err(why) => Err(why.to_owned()),
            };
            match done {
                Ok(answer) => answer.written(),
                Err(why) => {
                    return json!({
                        "jsonrpc": "2.0", "id": id, "error": {"code": -32603, "message": why}
                    });
                }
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
        /// What is asked of its terminals, where it has any.
        terminals: Option<Mutex<Vec<TerminalAsked>>>,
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
        fn has_terminals(&self) -> bool {
            self.terminals.is_some()
        }
        async fn terminal(&self, asked: TerminalAsked) -> Result<TerminalAnswer, String> {
            lock(self.terminals.as_ref().unwrap()).push(asked.clone());
            let ended = Exited {
                code: Some(3),
                signal: None,
            };
            Ok(match asked {
                TerminalAsked::Create(_) => TerminalAnswer::Created("t1".into()),
                TerminalAsked::Output(id) if id == "t1" => TerminalAnswer::Shown {
                    output: "so far".into(),
                    truncated: true,
                    exited: None,
                },
                TerminalAsked::Output(_) => return Err("no such terminal".into()),
                TerminalAsked::WaitForExit(_) => TerminalAnswer::Exited(ended),
                _ => TerminalAnswer::Done,
            })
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
        let asked =
            tokio::spawn(async move { asking.initialize("1.2.3", ClientOffers::default()).await });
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
            json!({"elicitation": {"form": {}, "url": {}}}),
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
                sign_ins: Vec::new(),
                logout: false,
            }
        );

        let asking = Arc::clone(&client);
        let asked =
            tokio::spawn(async move { asking.initialize("1.2.3", ClientOffers::default()).await });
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
    async fn the_hosts_terminal_and_files_are_never_the_programs() {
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
    }

    // A page is a question like any other: whoever answers reads its whole
    // address and says whether it was opened, and what is no page's address is
    // put to nobody.
    #[tokio::test]
    async fn a_page_a_program_asks_for_is_put_to_whoever_answers_and_opened_by_no_one_else() {
        for (answer, url, action) in [
            ("yes", "https://example.com/in?a=1", "accept"),
            ("no", "https://example.com/in?a=1", "decline"),
            ("yes", "file:///etc/passwd", "decline"),
            ("yes", "javascript:alert(1)", "decline"),
            ("yes", "https://example.com/ and more", "decline"),
        ] {
            let (_client, mut program, _) = pair(Heard {
                answer: Some(answer),
                ..Heard::default()
            });
            program
                .says(
                    json!({"jsonrpc": "2.0", "id": 2, "method": "elicitation/create",
                    "params": {"mode": "url", "url": url, "message": "Join the board"}}),
                )
                .await;
            assert_eq!(
                program.hears().await["result"],
                json!({"action": action}),
                "{answer} to {url}"
            );
        }
        let words = Question::page("Join the board", "https://example.com/in?a=1")
            .unwrap()
            .words();
        assert!(
            words.contains("https://example.com/in?a=1") && words.contains("Join the board"),
            "{words}"
        );
    }

    // What the protocol says of a terminal is read whole and answered in its
    // shapes, and what is no terminal's request is told so.
    #[tokio::test]
    async fn a_program_offered_terminals_is_answered_as_the_protocol_says() {
        let (client, mut program, heard) = pair(Heard {
            terminals: Some(Mutex::default()),
            ..Heard::default()
        });
        let asking = Arc::clone(&client);
        let asked = tokio::spawn(async move {
            asking
                .initialize("9", ClientOffers { terminal: true })
                .await
        });
        let offered = program
            .answers("initialize", json!({"protocolVersion": 1}))
            .await;
        assert_eq!(offered["clientCapabilities"]["terminal"], true);
        asked.await.unwrap().unwrap();
        for (method, params, expected) in [
            (
                "terminal/create",
                json!({"sessionId": "s", "command": "npm", "args": ["test"],
                       "env": [{"name": "CI", "value": "1"}], "cwd": "/workspace/app",
                       "outputByteLimit": 4096}),
                json!({"terminalId": "t1"}),
            ),
            (
                "terminal/output",
                json!({"sessionId": "s", "terminalId": "t1"}),
                json!({"output": "so far", "truncated": true}),
            ),
            (
                "terminal/wait_for_exit",
                json!({"sessionId": "s", "terminalId": "t1"}),
                json!({"exitCode": 3, "signal": null}),
            ),
            (
                "terminal/release",
                json!({"sessionId": "s", "terminalId": "t1"}),
                json!({}),
            ),
        ] {
            program
                .says(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
                .await;
            assert_eq!(program.hears().await["result"], expected, "{method}");
        }
        assert_eq!(
            lock(heard.terminals.as_ref().unwrap())[0],
            TerminalAsked::Create(TerminalCommand {
                program: "npm".into(),
                args: vec!["test".into()],
                env: vec![("CI".into(), "1".into())],
                folder: Some("/workspace/app".into()),
                limit: Some(4096),
            })
        );
        for (method, params) in [
            ("terminal/create", json!({"command": " "})),
            (
                "terminal/create",
                json!({"command": "x", "env": [{"name": "A B", "value": ""}]}),
            ),
            ("terminal/output", json!({})),
            ("terminal/output", json!({"terminalId": "t9"})),
            ("terminal/paint", json!({"terminalId": "t1"})),
        ] {
            program
                .says(json!({"jsonrpc": "2.0", "id": 2, "method": method, "params": params}))
                .await;
            assert!(
                program.hears().await["error"]["message"].is_string(),
                "{method} {params}"
            );
        }
    }

    // What is said is said in order, though nobody waits for its answer yet: a
    // turn stopped at once is stopped after it began.
    #[tokio::test]
    async fn what_stops_a_turn_never_overtakes_what_began_it() {
        let (client, mut program, _) = pair(Heard::default());
        let turn = client.prompt("s", &[Block::Text("go".into())]);
        client.cancel("s").unwrap();
        let first = program.hears().await;
        assert_eq!(first["method"], "session/prompt");
        assert_eq!(program.hears().await["method"], "session/cancel");
        program
            .says(json!({"jsonrpc": "2.0", "id": first["id"],
                         "result": {"stopReason": "cancelled"}}))
            .await;
        assert_eq!(turn.await.unwrap().reason, "cancelled");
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
        assert_eq!(client.cancel("s"), Err(AcpError::Closed));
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

    // One that asks without end and takes none of its answers is not heard past a
    // bound, so nothing is held for it without end; and one that takes them again is
    // answered whole.
    #[tokio::test]
    async fn a_program_that_takes_no_answer_is_not_heard_without_end() {
        const ASKED: usize = 20_000;
        let (_client, program, _) = pair(Heard::default());
        let Program { mut from, mut to } = program;
        let said = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&said);
        let asking = tokio::spawn(async move {
            for id in 0..ASKED {
                let ask = json!({"jsonrpc": "2.0", "id": id, "method": "no/such"});
                to.write_all(format!("{ask}\n").as_bytes()).await.unwrap();
                count.store(id + 1, std::sync::atomic::Ordering::SeqCst);
            }
            to
        });
        let heard = || said.load(std::sync::atomic::Ordering::SeqCst);
        // Until it goes no further.
        let mut before = usize::MAX;
        while heard() != before {
            before = heard();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(before < ASKED, "all {before} were taken");
        let mut answered = std::collections::HashSet::new();
        for _ in 0..ASKED {
            let answer: Value =
                serde_json::from_slice(&next_line(&mut from).await.expect("a line")).unwrap();
            answered.insert(answer["id"].as_u64().unwrap());
        }
        assert_eq!(answered.len(), ASKED, "each once");
        asking.await.unwrap();
    }
}
