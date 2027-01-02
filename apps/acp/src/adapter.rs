//! ACP's methods, each answered through the client protocol.
//!
//! One connection to the daemon serves every session the editor opens, made
//! when the first method needs it and made again if it is lost, each
//! session then attached again from the last position it was shown. Every
//! frame the host sends is read in order by one task, so what the editor is
//! shown keeps the order the host recorded; requests run beside it.
//!
//! An editor's session is named by its own identity and works in the host
//! session the host's `continued_in` names for it: itself until a restore
//! continues its conversation elsewhere, then that session, followed for
//! every request sent for it and again on every reconnect and
//! `session/load`. What is held of it here is the followed session's, and every
//! update the editor is sent names the editor's.

mod signing_in;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use oath_core::ids::{ApprovalRequestId, ArtifactId, SessionId, TurnId};
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    ApprovalPresentParams, ApprovalResolveParams, ArtifactGetParams, EditorServer, ModelListParams,
    NamedValue, PromptAttachment, Request, Response, SessionArchiveParams, SessionAttachParams,
    SessionCancelParams, SessionCreateParams, SessionDetachParams, SessionListParams,
    SessionOfferServersParams, SessionPromptParams, SessionRestorePointsParams, SessionSayParams,
    SessionUndoParams, SessionUndoResult,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{RestorePointListing, SaidTo, SessionSnapshot, UndoTarget};
use oath_protocol::envelope::EventFrame;
use oath_protocol::error::ProtocolErrorCode;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::Connector;
use crate::commands::OfSession;
use crate::giving::Gift;
use crate::options::Chosen;
use crate::rpc::{Peer, RpcError, code};
use crate::session::children::{Child, Place};
use crate::session::{self, Effect, Looks, Prints, Prompt, Question, Replay, Session, Step};
use crate::translate;
use crate::waiting::{Answered, PutOff, Said, Shows, Waits};
use crate::wire::{
    AgentCapabilities, ConfigOption, ConfigOptionsResponse, ContentBlock, Implementation,
    InitializeRequest, InitializeResponse, ListSessionsRequest, ListSessionsResponse, Marker,
    McpCapabilities, NewSessionRequest, NewSessionResponse, PROTOCOL_VERSION, PermissionOption,
    PermissionOptionKind, PermissionResponse, PermissionToolCall, PromptCapabilities,
    PromptRequest, PromptResponse, ReopenSessionRequest, RequestPermission, SessionCapabilities,
    SessionInfo, SessionNotification, SessionOptionsRequest, SessionRequest, SessionUpdate,
    SetConfigOptionRequest, SetTitleRequest, SetTitleResponse, StopReason, ToolCall,
    ToolCallContent, ToolCallStatus, ToolCallUpdate, ToolKind,
};

/// What this adapter calls itself to the host, before the editor says
/// what it is: the name an answer through it records.
pub const CLIENT_NAME: &str = "oath acp";

/// The longest client name the host records, in bytes.
const MAX_CLIENT_NAME_BYTES: usize = 128;

/// How many sessions `session/list` shows.
///
/// **Provisional.** ACP asks an agent to bound a page and this adapter sends
/// one: the newest of a folder's sessions are the ones a person reopens.
const LIST_LIMIT: u32 = 100;

/// The most lines one `artifact.get` asks for: the host's own bound.
const ARTIFACT_PAGE: u64 = 2_000;

/// The most of a patch's diff shown, in bytes.
///
/// **Provisional.** A diff past this is an edit no person reads in a tool
/// call's panel; its observation still says what changed, and the change
/// set is there to read whole.
const MAX_DIFF_BYTES: usize = 256 * 1024;

/// The most of an artifact given an editor whole, in bytes, where its address is one only this host
/// opens.
///
/// **Provisional.** Past what a person reads in a tool call; beyond it, it is named.
const MOST_EMBEDDED: usize = 1024 * 1024;

/// The longest arguments read to say what a call does, in bytes. **Provisional**: twice the largest file a
/// patch may write, which is the most of a call that could have run.
const MOST_ARGUMENTS: u64 = 16 * 1024 * 1024;

/// The most of a stored message shown, in bytes.
///
/// **Provisional.** A message is stored as an artifact when it is past the
/// ledger's inline bound; this is far past that, and an answer longer still
/// is shown cut, saying so.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// A request's answer, and what follows it once it is sent.
#[derive(Debug)]
pub(crate) struct Reply {
    /// The answer.
    pub(crate) result: Result<Value, RpcError>,
    /// The session a new, loaded or resumed answer opened, whose notices
    /// and waiting questions are sent once the editor knows it.
    then: Option<Opened>,
    /// The options it tells of a session.
    options: Option<Told>,
}

/// A session's options as an answer has them.
#[derive(Debug)]
struct Told {
    /// Nothing else tells of them until the answer is sent.
    answering: Answering,
    /// They; none where the answer came to an error, which tells of none.
    options: Option<Value>,
}

/// What tells of a session's options and its title waits for an answer that does, for as long as this is held:
/// what changed meanwhile is told after it, and not before, nor instead.
#[derive(Debug)]
struct Answering {
    adapter: Arc<Adapter>,
    session_id: SessionId,
}

impl Drop for Answering {
    fn drop(&mut self) {
        if let Some(session) = self.adapter.state().sessions.get_mut(&self.session_id) {
            session.answering = session.answering.saturating_sub(1);
        }
    }
}

/// How a session there is is opened again.
struct Again {
    /// Its folder, as the editor names it.
    cwd: PathBuf,
    /// Whether that folder is no more.
    gone: bool,
    /// Whether its history is shown.
    load: bool,
    /// The MCP servers the editor offers it, where it says which.
    servers: Option<Vec<EditorServer>>,
    /// The options given with it.
    given: Vec<crate::wire::InitialOption>,
}

/// What is told of a session once the editor knows it.
#[derive(Debug)]
struct Opened {
    session_id: SessionId,
    notices: Vec<Notice>,
    /// What waits for its person beside what is asked as a permission.
    waits: Vec<Waits>,
    /// Its agent's own questions, which its history did not show them.
    asks: Vec<session::PersonAsk>,
}

impl Reply {
    fn of<T: serde::Serialize>(value: &T) -> Self {
        Self {
            result: Ok(to_value(value)),
            then: None,
            options: None,
        }
    }

    fn error(error: RpcError) -> Self {
        Self {
            result: Err(error),
            then: None,
            options: None,
        }
    }
}

/// What a person is shown before they are asked.
struct Shown {
    /// The tool call it is shown in.
    id: String,
    title: String,
    /// What they are asked of it; none where they are not.
    asked: Option<Waits>,
    status: ToolCallStatus,
    content: Vec<ToolCallContent>,
}

/// What waits for a session's person, as far as it could be read.
#[derive(Debug, Default)]
struct Gathered {
    waits: Vec<Waits>,
    /// What begins the keys of those of which it is not known whether they wait.
    unknown: Vec<&'static str>,
}

impl From<Vec<Waits>> for Gathered {
    fn from(waits: Vec<Waits>) -> Self {
        Self {
            waits,
            unknown: Vec::new(),
        }
    }
}

/// Something the person should be told about a session.
#[derive(Debug, Clone)]
struct Notice {
    severity: &'static str,
    title: String,
    description: Option<String>,
}

/// The adapter.
#[derive(Debug)]
pub(crate) struct Adapter {
    me: Weak<Adapter>,
    peer: Peer,
    connector: Arc<dyn Connector>,
    state: std::sync::Mutex<State>,
    /// The connection to the daemon, while there is one.
    host: tokio::sync::Mutex<Option<Met>>,
    /// The page an agent's browser is watched on, served for as long as this is
    /// held.
    watched: std::sync::Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    /// The program each session shows the output of as it comes: let go of, it is shown no more.
    pub(crate) following: std::sync::Mutex<HashMap<SessionId, oneshot::Sender<()>>>,
    /// Held as a session's options, its title or its commands are looked up and told, so that what is told last
    /// is what was read last.
    telling: tokio::sync::Mutex<()>,
    /// Each session being attached, its lock held until what it replays is read: two at once would each take what the
    /// other waits for.
    attaching: std::sync::Mutex<HashMap<SessionId, Arc<tokio::sync::Mutex<()>>>>,
}

/// A connection to the daemon.
#[derive(Debug)]
struct Met {
    client: Arc<Client>,
    /// Ends once every session there was as it was made is attached by it.
    attaches: tokio::sync::watch::Receiver<()>,
}

/// Which of the editor's requests, for as long as it is not answered.
pub(crate) type Ticket = u64;

/// A request of the editor's that is not answered yet.
#[derive(Debug)]
struct Arrived {
    /// How the editor names it.
    id: Value,
    /// What it is of a session, for what has to wait for what.
    what: Arrival,
    /// Whether its session knows of it, being a prompt: the next one's words come after.
    is_known: bool,
    /// Whether it opens its session, which was not open as its turn came.
    opened: bool,
    /// The session it is of.
    session: Option<SessionId>,
    /// Told once the editor cancels it.
    cancelled: tokio::sync::watch::Sender<bool>,
}

/// A request of the editor's until it is answered, however that comes about.
pub(crate) struct UntilAnswered(Arc<Adapter>, Ticket);

impl Drop for UntilAnswered {
    fn drop(&mut self) {
        self.0.state().arrived.remove(&self.1);
    }
}

/// What a request of the editor's is, for the order requests are taken in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrival {
    /// `session/prompt`.
    Prompt,
    /// One that opens a session there is, or sets an option of it.
    Settles { opens: bool },
    /// `session/close` or `session/delete`.
    Close,
    /// Any other.
    Other,
}

/// What a cancel of the editor's is of.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Meant {
    /// Whatever is at work in a session.
    Session(SessionId),
    /// One prompt of a session's.
    Prompt(SessionId, Ticket),
    /// A child of a session's, and nothing else.
    Child(SessionId, Child),
}

#[derive(Debug, Default)]
struct State {
    initialized: bool,
    /// The editor's requests that are not answered yet.
    arrived: HashMap<Ticket, Arrived>,
    /// How many requests came before.
    tickets: Ticket,
    /// What this adapter calls itself to the host.
    client_name: Option<String>,
    /// Whether the editor shows a `notice`.
    notices: bool,
    /// Whether it shows its person a form.
    forms: bool,
    /// What its person put off.
    put_off: PutOff,
    /// Whether it opens a page for its person where it is asked to.
    opens_pages: bool,
    sessions: HashMap<SessionId, Session>,
    /// What was shown last of each change of their settings its person's agents proposed,
    /// which a yes is to.
    proposals: oath_protocol::proposal_words::Printed,
    /// Whether what extensions offer is to be looked up, for every session that is open.
    offers: bool,
    /// Whether the editor shows the agents and programs a session's agent gave tasks to as sessions.
    subagents: bool,
    /// Whether it tells plans apart by their names.
    names_plans: bool,
    /// Whether it shows that a conversation was made shorter.
    compactions: bool,
    /// Who was signed in, as it was last told.
    told_access: Option<crate::wire::AuthStatus>,
}

impl State {
    /// The session shown at `place`: one that is open, or a child of one's.
    fn at(&mut self, place: Place) -> Option<&mut Session> {
        (self.sessions.get_mut(&place.session)).and_then(|session| session.within(place.child))
    }
}

impl Adapter {
    pub(crate) fn new(peer: Peer, connector: Arc<dyn Connector>) -> Arc<Self> {
        let put_off = PutOff::kept_in(connector.put_off());
        Arc::new_cyclic(|me| Self {
            me: Weak::clone(me),
            peer,
            connector,
            state: std::sync::Mutex::new(State {
                put_off,
                ..State::default()
            }),
            host: tokio::sync::Mutex::new(None),
            watched: std::sync::Mutex::default(),
            following: std::sync::Mutex::default(),
            telling: tokio::sync::Mutex::default(),
            attaching: std::sync::Mutex::default(),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Do what the editor's request `ticket` asks.
    async fn request(self: &Arc<Self>, ticket: Ticket, method: &str, params: Value) -> Reply {
        if method != "initialize" && !self.state().initialized {
            return Reply::error(RpcError::new(
                code::INVALID_REQUEST,
                "initialize comes first",
            ));
        }
        let named = params.get("sessionId").filter(|id| id.is_string()).cloned();
        if (named.as_ref().and_then(Value::as_str)).is_some_and(|id| id.parse::<Child>().is_ok()) {
            return Reply::error(RpcError::invalid_params(
                "a session within another takes a cancel and nothing else: it is spoken to by the \
                 agent that gave it its task, and by you with `/tell`",
            ));
        }
        let answered = match method {
            "initialize" => self.initialize(params),
            "session/new" => self.new_session(params).await,
            "session/load" => self.reopen(ticket, params, true).await,
            "session/resume" => self.reopen(ticket, params, false).await,
            "session/list" => self.list(params).await,
            "session/prompt" => self
                .prompt(ticket, params)
                .await
                .map(|reason| Reply::of(&reason)),
            "session/close" => self.close(ticket, params).await,
            "session/delete" => self.delete(ticket, params).await,
            "session/set_config_option" => self.set_config_option(ticket, params).await,
            "session/options" => self.options(params).await,
            "session/set_title" => self.set_title(params).await,
            "authenticate" => self.authenticate(ticket, params).await,
            "auth/status" => Ok(Reply::of(&self.auth_status().await)),
            _ => Err(RpcError::new(
                code::METHOD_NOT_FOUND,
                format!("{method} is not offered"),
            )),
        };
        let mut reply = answered.unwrap_or_else(Reply::error);
        // Which session it is that there is not, as the protocol has it.
        if let Err(error) = &mut reply.result
            && error.code == code::RESOURCE_NOT_FOUND
            && error.data.is_none()
        {
            error.data = named.map(|session| json!({ "sessionId": session }));
        }
        reply
    }

    /// Take note of the editor's request `id` as it is read, before any after it: a prompt a
    /// cancel may be of, a close what comes after it waits behind.
    pub(crate) fn arrives(&self, id: &Value, method: &str, params: &Value) -> Ticket {
        let session = (params.get("sessionId").and_then(Value::as_str))
            .and_then(|session| session.parse::<SessionId>().ok());
        let mut state = self.state();
        state.tickets += 1;
        let ticket = state.tickets;
        state.arrived.insert(
            ticket,
            Arrived {
                id: id.clone(),
                what: match method {
                    "session/prompt" => Arrival::Prompt,
                    "session/load" | "session/resume" => Arrival::Settles { opens: true },
                    "session/set_config_option" => Arrival::Settles { opens: false },
                    "session/close" | "session/delete" => Arrival::Close,
                    _ => Arrival::Other,
                },
                is_known: false,
                opened: false,
                session,
                cancelled: tokio::sync::watch::Sender::new(false),
            },
        );
        ticket
    }

    /// Mark what the editor's notification cancels, as it is read; what of it is then to be done,
    /// if anything is.
    pub(crate) fn marks(&self, method: &str, params: &Value) -> Option<Meant> {
        let mut state = self.state();
        match method {
            "session/cancel" => {
                let named = params.get("sessionId")?.as_str()?;
                // A child's, which has no prompt of the editor's: what it does, and nothing of its giver's.
                if let Ok(child) = named.parse::<Child>() {
                    return (state.sessions.values())
                        .find(|session| session.may_cancel(child))
                        .map(|session| Meant::Child(session.id, child));
                }
                let session = named.parse().ok()?;
                for arrived in state.arrived.values() {
                    if arrived.what == Arrival::Prompt && arrived.session == Some(session) {
                        arrived.cancelled.send_replace(true);
                    }
                }
                // Its prompts already going, and nothing of the session's begins until the host
                // has answered this.
                let going = state.sessions.get_mut(&session)?;
                going.cancelling += 1;
                going.is_to_stop();
                for prompt in going.prompt.iter_mut().chain(&mut going.beside) {
                    prompt.cancelled = true;
                }
                Some(Meant::Session(session))
            }
            "$/cancel_request" => {
                let id = params.get("requestId")?;
                let (ticket, arrived) = state
                    .arrived
                    .iter()
                    .find(|(_, arrived)| arrived.id == *id)
                    .map(|(ticket, arrived)| (*ticket, arrived))?;
                arrived.cancelled.send_replace(true);
                // Any other ends as it would, and is answered as cancelled.
                let session = arrived
                    .session
                    .filter(|_| arrived.what == Arrival::Prompt)?;
                let going = state.sessions.get_mut(&session)?;
                going.cancelling += 1;
                going.is_to_stop_for(ticket);
                if let Some(prompt) = going.prompt_named(ticket) {
                    prompt.cancelled = true;
                }
                Some(Meant::Prompt(session, ticket))
            }
            // Anything else is ignored, as ACP has a receiver ignore what it does not know.
            _ => None,
        }
    }

    /// Whether the editor cancelled the request `ticket`.
    fn is_cancelled(&self, ticket: Ticket) -> bool {
        (self.state().arrived.get(&ticket)).is_some_and(|arrived| *arrived.cancelled.borrow())
    }

    /// Wait until the editor cancels the request `ticket`.
    async fn until_cancelled(&self, ticket: Ticket) {
        let told = (self.state().arrived.get(&ticket)).map(|arrived| arrived.cancelled.subscribe());
        if let Some(mut told) = told
            && told.wait_for(|cancelled| *cancelled).await.is_ok()
        {
            return;
        }
        // It is over, and no one is left to cancel it.
        std::future::pending().await
    }

    /// Answer the editor's request `ticket`: one it cancelled as cancelled, whatever it came to. It
    /// is here until what [`Self::until_answered`] gave is let go of.
    pub(crate) async fn answer(
        self: &Arc<Self>,
        ticket: Ticket,
        method: &str,
        params: Value,
    ) -> Reply {
        let mut reply = self.request(ticket, method, params).await;
        let cancelled = self.is_cancelled(ticket);
        // One it opened that was not open is not left open where it is told that it is not.
        let opened = (self.state().arrived.get(&ticket))
            .filter(|arrived| arrived.opened)
            .and_then(|arrived| arrived.session);
        if let Some(session_id) = opened.filter(|_| cancelled || reply.result.is_err())
            && self.state().sessions.contains_key(&session_id)
            && let Ok(client) = self.host(None).await
        {
            self.forget(&client, session_id).await;
        }
        if !cancelled {
            return reply;
        }
        if method == "session/prompt" {
            return Reply::of(&PromptResponse {
                stop_reason: StopReason::Cancelled,
            });
        }
        // A session opened meanwhile is let go of: the editor was never told of it.
        if let (true, Some(opened)) = (method == "session/new", reply.then.take()) {
            let session_id = opened.session_id;
            self.let_go_of_new(session_id).await;
        }
        reply.result = Err(RpcError::cancelled("the request was cancelled"));
        reply.then = None;
        // What it set is set, and is told as anything else that changed.
        if let Some(told) = &mut reply.options {
            told.options = None;
        }
        reply
    }

    /// What holds the editor's request `ticket` as not yet answered: let go of, what waits for it
    /// goes on.
    pub(crate) fn until_answered(self: &Arc<Self>, ticket: Ticket) -> UntilAnswered {
        UntilAnswered(Arc::clone(self), ticket)
    }

    /// Wait until no request that came before `ticket` for `session_id` is one that `blocks`, at
    /// most `most`.
    ///
    /// # Errors
    ///
    /// Where the editor cancels the request meanwhile: nothing of it is to be done.
    async fn after(
        &self,
        ticket: Ticket,
        session_id: SessionId,
        most: std::time::Duration,
        blocks: impl Fn(&Arrived) -> bool,
    ) -> Result<(), RpcError> {
        let began = std::time::Instant::now();
        while began.elapsed() < most
            && (self.state().arrived.iter()).any(|(before, arrived)| {
                *before < ticket && arrived.session == Some(session_id) && blocks(arrived)
            })
        {
            if self.is_cancelled(ticket) {
                return Err(RpcError::cancelled("the request was cancelled"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok(())
    }

    /// The session of the prompt `ticket` knows of it: the next may come.
    fn is_known_of(&self, ticket: Ticket) {
        if let Some(arrived) = self.state().arrived.get_mut(&ticket) {
            arrived.is_known = true;
        }
    }

    /// Let go of a session whose opening was cancelled: nothing was said in it, so it is put
    /// where nobody is shown it.
    async fn let_go_of_new(self: &Arc<Self>, session_id: SessionId) {
        if let Ok(client) = self.host(None).await {
            self.forget(&client, session_id).await;
            let _ = client
                .call(Request::SessionArchive(SessionArchiveParams { session_id }))
                .await;
        }
    }

    /// After an answer is sent: tell the person what they should know about
    /// the session it opened, and put its waiting questions to the editor.
    pub(crate) async fn follow(self: &Arc<Self>, reply: Reply) {
        if let Some(Told { answering, options }) = reply.options {
            let session_id = answering.session_id;
            if let (Some(options), Some(session)) =
                (options, self.state().sessions.get_mut(&session_id))
            {
                session.told_options = Some(options);
            }
            drop(answering);
            if reply.then.is_none() {
                self.is_known(session_id).await;
                if let Ok(client) = self.host(None).await {
                    self.show_settings(&client, session_id).await;
                }
            }
        }
        let Some(Opened {
            session_id,
            notices,
            waits,
            asks,
        }) = reply.then
        else {
            return;
        };
        self.is_known(session_id).await;
        for notice in notices {
            self.tell(session_id, notice).await;
        }
        self.show_usage(session_id).await;
        if let Ok(client) = self.host(None).await {
            self.show_settings(&client, session_id).await;
            self.offer_commands(&client, session_id).await;
            self.present_waiting(&client, session_id).await;
            self.put_to_them(&client, session_id, waits.into(), false)
                .await;
            for ask in asks {
                if self.state().forms {
                    self.ask_the_question(session_id, ask).await;
                } else {
                    self.say(session_id, ask.said()).await;
                }
            }
        }
    }

    /// The editor knows `session_id` from here on: show it what came of it meanwhile, in order.
    async fn is_known(self: &Arc<Self>, session_id: SessionId) {
        loop {
            let untold = {
                let mut state = self.state();
                let Some(session) = state.sessions.get_mut(&session_id) else {
                    return;
                };
                match &mut session.untold {
                    None => return,
                    Some(untold) if untold.is_empty() => {
                        session.untold = None;
                        return;
                    }
                    Some(untold) => std::mem::take(untold),
                }
            };
            let client = self.host(None).await.ok();
            for effect in untold {
                match (&client, effect) {
                    (Some(client), effect) => self.apply(client, session_id.into(), effect).await,
                    // With no host there what needs one is let go of: questions are put to the
                    // editor once one is again.
                    (None, Effect::Update(update)) => self.update(session_id, update).await,
                    (None, Effect::Over(prompt, ending)) => prompt.ends(ending),
                    (None, _) => {}
                }
            }
            if client.is_none()
                && let Some(session) = self.state().sessions.get_mut(&session_id)
            {
                session.nothing_is_presented();
            }
        }
    }

    /// Tell the editor which commands the person may run in `session_id`:
    /// each MCP prompt an integration that takes part offers, as its server
    /// last listed it. A host that cannot list them leaves the editor's
    /// commands as they were.
    async fn offer_commands(&self, client: &Client, session_id: SessionId) {
        let _telling = self.telling.lock().await;
        if let Some(listed) = Self::extensions(client).await {
            self.offer_those_of(&listed, session_id).await;
        }
    }

    /// The same, in every session the editor has open, once for all that changed since it was looked up last.
    async fn offer_everywhere(&self, client: &Client) {
        let _telling = self.telling.lock().await;
        let open: Vec<SessionId> = {
            let mut state = self.state();
            state.offers = false;
            (state.sessions.values())
                .filter(|session| session.untold.is_none())
                .map(|session| session.id)
                .collect()
        };
        if open.is_empty() {
            return;
        }
        if let Some(listed) = Self::extensions(client).await {
            for session_id in open {
                self.offer_those_of(&listed, session_id).await;
            }
        }
    }

    /// The extensions the host lists.
    async fn extensions(client: &Client) -> Option<Vec<oath_protocol::command::ExtensionEntry>> {
        let list = oath_protocol::command::ExtensionListParams {};
        match client.call(Request::ExtensionList(list)).await {
            Ok(Response::ExtensionList(listed)) => Some(listed.extensions),
            _ => None,
        }
    }

    /// Tell the editor the commands of `session_id` with what the extensions `listed` offer, where it was told
    /// otherwise.
    async fn offer_those_of(
        &self,
        listed: &[oath_protocol::command::ExtensionEntry],
        session_id: SessionId,
    ) {
        // Undo and redo beside the MCP prompts; an editor's servers are offered
        // to the session it works in.
        let mut commands = commands(listed, self.host_of(session_id));
        commands.extend(crate::undo::commands());
        commands.sort_by(|a, b| a.name.cmp(&b.name));
        let now = to_value(&commands);
        {
            let mut state = self.state();
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return;
            };
            // Once: offered again after every prompt, and as an extension is enabled.
            if session.told_commands.as_ref() == Some(&now) {
                return;
            }
            session.told_commands = Some(now);
        }
        self.update(
            session_id,
            SessionUpdate::AvailableCommandsUpdate {
                available_commands: commands,
            },
        )
        .await;
    }

    /// The editor has gone: close the connection, and leave every session
    /// running as it was.
    pub(crate) async fn leave(&self) {
        if let Some(met) = self.host.lock().await.take()
            && let Ok(client) = Arc::try_unwrap(met.client)
        {
            client.close().await;
        }
    }

    // ---- initialize ---------------------------------------------------------

    fn initialize(&self, params: Value) -> Result<Reply, RpcError> {
        let request: InitializeRequest = parse(by_this_versions_names(params))?;
        // One whose newest is the next shows a notice without saying so.
        let is_newer = request.protocol_version > u64::from(PROTOCOL_VERSION);
        let in_a_terminal;
        {
            let mut state = self.state();
            state.initialized = true;
            state.client_name = Some(client_name(request.client_info.as_ref()));
            let ways = request.client_capabilities.elicitation.unwrap_or_default();
            let has = |way: Option<Value>| way.is_some_and(|way| !way.is_null());
            state.subagents = has(request.client_capabilities.subagents);
            state.names_plans = has(request.client_capabilities.plan);
            state.opens_pages = has(ways.url);
            state.forms = has(ways.form);
            let shows = request.client_capabilities.session.unwrap_or_default();
            state.notices = is_newer || shows.notices.is_some();
            state.compactions = has(shows.compaction);
            in_a_terminal =
                (request.client_capabilities.auth).is_some_and(|auth| auth.terminal == Some(true));
        }
        // The editor asked for its newest; this is the one this adapter
        // speaks, whatever it asked for, and an editor that cannot speak it
        // closes the connection.
        Ok(Reply::of(&InitializeResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_capabilities: AgentCapabilities {
                load_session: true,
                prompt_capabilities: PromptCapabilities {
                    image: true,
                    audio: true,
                    embedded_context: true,
                },
                mcp_capabilities: McpCapabilities {
                    http: true,
                    sse: false,
                },
                session_capabilities: SessionCapabilities {
                    list: Marker {},
                    resume: Marker {},
                    close: Marker {},
                    delete: Marker {},
                    options: Marker {},
                    title: Marker {},
                },
                auth: crate::wire::AuthCapabilities { status: Marker {} },
            },
            agent_info: Implementation {
                name: "oath".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                title: Some("Oath".to_owned()),
            },
            auth_methods: self.auth_methods(in_a_terminal),
        }))
    }

    // ---- sessions -------------------------------------------------------------

    async fn new_session(self: &Arc<Self>, params: Value) -> Result<Reply, RpcError> {
        let request: NewSessionRequest = parse(params)?;
        let cwd = folder(&request.cwd)?;
        let servers = servers(&request.mcp_servers)?;
        well_formed(&request.config_options)?;
        let client = self.host(Some(&cwd)).await?;
        self.can_be_answered(&client).await?;
        // Created at once, its objective naming where it works; the folder is
        // the session's, refused by the host if it may not be.
        let created = client
            .call(Request::SessionCreate(SessionCreateParams {
                principal_id: None,
                objective: format!(
                    "Work with the person through their editor, in {}.",
                    cwd.display()
                ),
                workspace: Some(request.cwd.clone()),
            }))
            .await;
        let created = match created {
            Ok(Response::SessionCreate(created)) => created,
            Ok(_) => return Err(mismatched("session.create")),
            Err(error) => return Err(self.refused_unset(&client, host_error(error)).await),
        };
        let session_id = created.session.session_id;
        let snapshot = self.attach(&client, session_id, cwd, None, false).await?;
        let answering = self.answering(session_id);
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            session.servers = Some(servers.clone());
        }
        let (notices, mut waits) = self.offer(&client, session_id, servers).await;
        waits.extend(crate::waiting::of_snapshot(&snapshot));
        let config_options = self
            .set_as_opened(&client, session_id, request.config_options)
            .await;
        Ok(Reply {
            options: Some(Told {
                answering,
                options: Some(to_value(&config_options)),
            }),
            result: Ok(to_value(&NewSessionResponse {
                session_id: session_id.to_string(),
                config_options,
            })),
            then: Some(Opened {
                session_id,
                notices,
                waits,
                asks: Vec::new(),
            }),
        })
    }

    /// `session/load`, which replays the session's history before it
    /// answers, or `session/resume`, which does not.
    async fn reopen(
        self: &Arc<Self>,
        ticket: Ticket,
        params: Value,
        load: bool,
    ) -> Result<Reply, RpcError> {
        let request: ReopenSessionRequest = parse(params)?;
        let session_id = session_id(&request.session_id)?;
        self.after(ticket, session_id, ANY_TIME, |before| {
            matches!(
                before.what,
                Arrival::Close | Arrival::Settles { opens: true }
            )
        })
        .await?;
        {
            let mut state = self.state();
            let was_open = state.sessions.contains_key(&session_id);
            if let Some(arrived) = state.arrived.get_mut(&ticket) {
                arrived.opened = !was_open;
            }
        }
        let cwd = folder(&request.cwd)?;
        let servers = request.mcp_servers.as_deref().map(servers).transpose()?;
        well_formed(&request.config_options)?;
        // A folder that is gone is no folder for a daemon to start in.
        let client = self
            .host(Some(cwd.as_path()).filter(|cwd| cwd.is_dir()))
            .await?;
        // The folder is checked before anything of the session is shown:
        // ACP reopens a session in the folder it was opened in. One that no
        // longer exists is loaded read only, its history shown and a prompt
        // refused saying why.
        let first = self
            .attach(&client, session_id, cwd.clone(), None, false)
            .await?;
        let works_in = first.session.workspace.as_deref().map(Path::new);
        let named = named_folder(&cwd);
        if works_in.is_none() || works_in != named.as_ref().map(|(path, _)| path.as_path()) {
            self.forget(&client, session_id).await;
            return Err(works_elsewhere(session_id, &cwd));
        }
        let answering = self.answering(session_id);
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            // An editor that opens what is open to it already shows it anew, and is told all of it again.
            session.nothing_is_told();
        }
        let again = Again {
            gone: named.is_some_and(|(_, exists)| !exists),
            cwd,
            load,
            servers,
            given: request.config_options,
        };
        Ok(match self.opened(&client, session_id, first, again).await {
            Ok((config_options, then)) => Reply {
                options: Some(Told {
                    answering,
                    options: Some(to_value(&config_options)),
                }),
                result: Ok(to_value(&ConfigOptionsResponse { config_options })),
                then: Some(then),
            },
            // What was set meanwhile of a session that was open, and stays so, is still to be told.
            Err(refused) => Reply {
                options: Some(Told {
                    answering,
                    options: None,
                }),
                ..Reply::error(refused)
            },
        })
    }

    /// A session of this folder's that is attached, `first` being how it was, opened as `again` has it: its
    /// options, and what is told of it once the editor knows it.
    async fn opened(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
        first: SessionSnapshot,
        again: Again,
    ) -> Result<(Vec<ConfigOption>, Opened), RpcError> {
        let Again {
            cwd,
            gone,
            load,
            servers,
            given,
        } = again;
        // The session it works in, as the host says it now: a load shows that
        // session's history, the turns an undo took back gone from it.
        let followed = self.continuation(client, session_id).await?;
        let mut notices: Vec<Notice> = followed
            .as_ref()
            .map(|(continues, _)| continued(*continues))
            .into_iter()
            .collect();
        notices.extend(self.continuation_deleted(session_id).map(|deleted| Notice {
            severity: "warning",
            title: deleted.message,
            description: None,
        }));
        if gone {
            notices.push(Notice {
                severity: "warning",
                title: format!(
                    "The folder {} no longer exists",
                    oath_core::text::reveal(&cwd.display().to_string())
                ),
                description: Some(
                    "This session is read only here: its history is shown, and a prompt \
                     is refused. Restore the folder to go on, or start a new session in \
                     a folder that exists."
                        .to_owned(),
                ),
            });
        }
        // A task its daemon held for its person is the session's that was opened, whichever it goes on in.
        let held = first.session.held.clone();
        let snapshot = if load {
            self.attach(client, session_id, cwd, Some(EventCursor::BEGINNING), true)
                .await?
        } else {
            followed.map_or(first, |(_, snapshot)| snapshot)
        };
        // A load showed them; a form is shown whichever it was.
        let asks: Vec<session::PersonAsk> = if gone || (load && !self.state().forms) {
            Vec::new()
        } else {
            (snapshot.pending_questions.iter())
                .map(|asked| session::PersonAsk {
                    id: asked.question_id,
                    question: asked.question.clone(),
                    choices: asked.choices.clone(),
                    turn: None,
                })
                .collect()
        };
        let mut waits = if gone {
            Vec::new()
        } else {
            let mut waits = Self::what_waits(client, &snapshot, true).await.waits;
            if snapshot.session.held.is_none() {
                waits.extend((held.as_ref()).map(|held| crate::waiting::of_held(session_id, held)));
            }
            waits
        };
        if let Some(servers) = servers {
            if let Some(session) = self.state().sessions.get_mut(&session_id) {
                session.servers = Some(servers.clone());
            }
            let (said, servers) = self.offer(client, self.host_of(session_id), servers).await;
            notices.extend(said);
            // As they are now, and not as they were before this offer.
            waits.retain(|one| !one.key.starts_with(crate::waiting::SERVER));
            waits.extend(servers);
        }
        let config_options = self.set_as_opened(client, session_id, given).await;
        // How each child of its is now, after the answer: what a load showed of them was so then. What comes of
        // it from here on comes after that.
        if let Some(session) = self.state().sessions.get_mut(&session_id)
            && session.untold.is_none()
        {
            session.untold = Some(session.children_now());
        }
        let opened = Opened {
            session_id,
            notices,
            waits,
            asks,
        };
        Ok((config_options, opened))
    }

    /// Attach to the session the editor's `session_id` works in from
    /// `cursor`, holding it here, and wait until the replay is all read:
    /// shown, when `show`, as the history it is.
    async fn attach(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
        cwd: PathBuf,
        cursor: Option<EventCursor>,
        show: bool,
    ) -> Result<SessionSnapshot, RpcError> {
        let alone = self.alone(session_id).await;
        self.attach_alone(alone, client, session_id, cwd, cursor, show)
            .await
    }

    /// Until this is the one that attaches `session_id`.
    async fn alone(&self, session_id: SessionId) -> tokio::sync::OwnedMutexGuard<()> {
        let one = {
            let mut attaching =
                (self.attaching.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
            attaching.retain(|_, one| Arc::strong_count(one) > 1);
            Arc::clone(attaching.entry(session_id).or_default())
        };
        one.lock_owned().await
    }

    /// [`Self::attach`], `alone` being this session's.
    async fn attach_alone(
        self: &Arc<Self>,
        alone: tokio::sync::OwnedMutexGuard<()>,
        client: &Arc<Client>,
        session_id: SessionId,
        cwd: PathBuf,
        cursor: Option<EventCursor>,
        show: bool,
    ) -> Result<SessionSnapshot, RpcError> {
        let (done, replayed) = oneshot::channel();
        let (held, host, again) = {
            let mut state = self.state();
            let (forms, subagents) = (state.forms, state.subagents);
            let held = state.sessions.contains_key(&session_id);
            let session = state
                .sessions
                .entry(session_id)
                .or_insert_with(|| Session::new(session_id, cwd.clone()));
            session.cwd = cwd;
            session.forms = forms;
            session.shows_children(subagents);
            if show && cursor == Some(EventCursor::BEGINNING) {
                // Its replay is shown as it comes, before the load is answered, and holds what was
                // to be told.
                session.forget_untold();
            }
            let mut again = Vec::new();
            if show && cursor == Some(EventCursor::BEGINNING) {
                // What is asked for a child is asked anew once that is shown again.
                again = session.childrens_requests();
                session.show_again();
            }
            session.replay = Some(Replay {
                by: Arc::as_ptr(client) as usize,
                show,
                done: Some(done),
            });
            (held, session.host, again)
        };
        for request in again {
            self.withdraw(request).await;
        }
        // The session the editor's works.
        let attached = client
            .call(Request::SessionAttach(SessionAttachParams {
                session_id: host,
                cursor,
            }))
            .await;
        let snapshot = match attached {
            Ok(Response::SessionAttach(result)) => result.snapshot,
            other => {
                if !held {
                    self.state().sessions.remove(&session_id);
                }
                return Err(other.map_or_else(host_error, |_| mismatched("session.attach")));
            }
        };
        {
            let mut state = self.state();
            if let Some(session) = state.sessions.get_mut(&session_id) {
                session.rooted(
                    snapshot
                        .agents
                        .iter()
                        .find(|agent| agent.parent_agent_id.is_none())
                        .map(|agent| agent.agent_id),
                );
                // What comes after this is what it may miss, where it is told of nothing before it.
                if cursor.is_none()
                    && session
                        .cursor
                        .is_none_or(|at| at.is_before(snapshot.cursor))
                {
                    session.cursor = Some(snapshot.cursor);
                }
                session.settle(&snapshot);
                session.seed_turn(snapshot.current_turn_id);
                session.seed(&snapshot.pending_approvals);
                session.seed_sign_ins(&snapshot.pending_sign_ins);
            }
        }
        replayed
            .await
            .map_err(|_| RpcError::internal("the connection to the host was lost"))?;
        drop(alone);
        let children = {
            let mut state = self.state();
            (state.sessions.get_mut(&session_id)).map_or_else(Vec::new, |session| {
                session.spent.take(&snapshot);
                let mut news = session.knows(&snapshot);
                let progress = snapshot.progress.as_ref();
                news.extend(
                    progress.and_then(|progress| session.means(progress, Some(snapshot.cursor))),
                );
                match &mut session.untold {
                    Some(untold) => {
                        untold.extend(news);
                        Vec::new()
                    }
                    None => news,
                }
            })
        };
        for effect in children {
            self.apply(client, session_id.into(), effect).await;
        }
        Ok(snapshot)
    }

    /// Stop holding a session here, and stop receiving it.
    async fn forget(&self, client: &Client, session_id: SessionId) {
        let host = self
            .state()
            .sessions
            .remove(&session_id)
            .map_or(session_id, |session| session.host);
        let _ = client
            .call(Request::SessionDetach(SessionDetachParams {
                session_id: host,
            }))
            .await;
    }

    /// Offer the editor's MCP servers: what is said of those that are not taken, and what waits of the
    /// rest for their person to let it run.
    async fn offer(
        &self,
        client: &Client,
        session_id: SessionId,
        servers: Vec<EditorServer>,
    ) -> (Vec<Notice>, Vec<Waits>) {
        let offered = client
            .call(Request::SessionOfferServers(SessionOfferServersParams {
                session_id,
                servers,
            }))
            .await;
        match offered {
            Ok(Response::SessionOfferServers(result)) => (
                (result.servers.iter())
                    .filter_map(|server| {
                        let why = server.refused.as_ref()?;
                        Some(Notice {
                            severity: "warning",
                            title: format!(
                                "Your editor's MCP server `{}` was not taken",
                                oath_core::text::reveal(&server.name)
                            ),
                            description: Some(why.clone()),
                        })
                    })
                    .collect(),
                (result.servers.iter())
                    .filter_map(crate::waiting::of_server)
                    .collect(),
            ),
            Ok(_) => (Vec::new(), Vec::new()),
            Err(error) => (
                vec![Notice {
                    severity: "warning",
                    title: "The editor's MCP servers were not offered".to_owned(),
                    description: Some(host_error(error).message),
                }],
                Vec::new(),
            ),
        }
    }

    async fn list(self: &Arc<Self>, params: Value) -> Result<Reply, RpcError> {
        let request: ListSessionsRequest =
            parse(if params.is_null() { json!({}) } else { params })?;
        let cwd = request.cwd.as_deref().map(folder).transpose()?;
        // A folder that is gone is no folder for a daemon to start in, and its
        // sessions are listed by the name each recorded it by.
        let named = cwd
            .as_deref()
            .and_then(named_folder)
            .and_then(|(path, _)| path.to_str().map(str::to_owned));
        let client = self.host(cwd.as_deref().filter(|cwd| cwd.is_dir())).await?;
        let Response::SessionList(listed) = client
            .call(Request::SessionList(SessionListParams {
                principal_id: None,
                limit: Some(LIST_LIMIT),
                workspace: named.or(request.cwd),
                // A session that has ended is history, read with `oath`; one
                // an editor opens is one that can still take a turn, and the
                // host chooses those before the limit applies.
                open: true,
                archived: false,
                cursor: request.cursor,
            }))
            .await
            .map_err(host_error)?
        else {
            return Err(mismatched("session.list"));
        };
        let sessions = listed
            .sessions
            .into_iter()
            .filter_map(|summary| {
                let title = listed_title(&summary);
                Some(SessionInfo {
                    session_id: summary.session_id.to_string(),
                    cwd: summary.workspace?,
                    title,
                    updated_at: summary.updated_at.to_rfc3339(),
                })
            })
            .collect();
        Ok(Reply::of(&ListSessionsResponse {
            sessions,
            next_cursor: listed.next_cursor,
        }))
    }

    /// The editor's close: what is at work in the session stopped, whoever began it, as ACP asks,
    /// each call shown to its end, and the session let go of here. The session itself goes on, to
    /// be loaded again; a person ends one with `oath session close`. One not open here is closed.
    async fn close(self: &Arc<Self>, ticket: Ticket, params: Value) -> Result<Reply, RpcError> {
        let request: SessionRequest = parse(params)?;
        let Ok(session_id) = session_id(&request.session_id) else {
            return Ok(Reply::of(&json!({})));
        };
        // What opens it has opened it first.
        self.after(ticket, session_id, ANY_TIME, |before| {
            before.what == Arrival::Settles { opens: true }
        })
        .await?;
        let (host, said) = {
            let mut state = self.state();
            for (before, arrived) in &state.arrived {
                if *before < ticket
                    && arrived.what == Arrival::Prompt
                    && arrived.session == Some(session_id)
                {
                    arrived.cancelled.send_replace(true);
                }
            }
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return Ok(Reply::of(&json!({})));
            };
            session.is_to_stop();
            for prompt in session.prompt.iter_mut().chain(&mut session.beside) {
                prompt.cancelled = true;
            }
            (session.host, session.take_back_all())
        };
        let client = self.host(None).await?;
        // Whatever works there, whether or not it is known here: between two turns none is.
        self.stop_on_host(&client, host, None).await;
        self.take_back(&client, host, said).await;
        let began = std::time::Instant::now();
        let works = || {
            let state = self.state();
            let session = state.sessions.get(&session_id);
            session.is_some_and(Session::works)
        };
        while works() && began.elapsed() < TO_CLOSE {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        if works() {
            self.tell(
                session_id,
                Notice {
                    severity: "warning",
                    title: "What this session was doing has not stopped yet".to_owned(),
                    description: Some(format!(
                        "It was told to. `oath session show {}` says how it stands.",
                        oath_core::ids::short_form(&session_id)
                    )),
                },
            )
            .await;
        }
        let (withdrawn, host, still_held) = {
            let mut state = self.state();
            let Some(mut session) = state.sessions.remove(&session_id) else {
                return Ok(Reply::of(&json!({})));
            };
            session.finish_all(&Ok(StopReason::Cancelled));
            let host = session.host;
            let still_held = state.sessions.values().any(|other| other.host == host);
            (session.requests(), host, still_held)
        };
        for request in withdrawn {
            self.withdraw(request).await;
        }
        if !still_held {
            let _ = client
                .call(Request::SessionDetach(SessionDetachParams {
                    session_id: host,
                }))
                .await;
        }
        // Its prompts are answered first.
        let _ = self
            .after(ticket, session_id, TO_CLOSE, |before| {
                before.what == Arrival::Prompt
            })
            .await;
        Ok(Reply::of(&json!({})))
    }

    /// The editor's delete, which archives: deleting a session is irreversible
    /// and asks the person to say they mean it, which an editor's request does
    /// not, so the session is let go of here, as a close lets go of it, and
    /// archived, hidden from the list and still the person's to delete with
    /// `oath session delete` or to unarchive.
    ///
    /// The session archived is the one the editor's works in, read from the
    /// host as it is now: the fork an undo continued it in, and never the
    /// archived original; one whose continuation was deleted is refused,
    /// naming it.
    async fn delete(self: &Arc<Self>, ticket: Ticket, params: Value) -> Result<Reply, RpcError> {
        let request: SessionRequest = parse(params.clone())?;
        // One there is not is deleted.
        let Ok(session_id) = session_id(&request.session_id) else {
            return Ok(Reply::of(&json!({})));
        };
        self.after(ticket, session_id, ANY_TIME, |before| {
            before.what == Arrival::Settles { opens: true }
        })
        .await?;
        let client = self.host(None).await?;
        let listed = match listing(&client, session_id).await {
            Err(error) if error.code == code::RESOURCE_NOT_FOUND => {
                return Ok(Reply::of(&json!({})));
            }
            listed => listed?,
        };
        if let Some(deleted) = listed.continuation_deleted {
            return Err(deleted_continuation(session_id, deleted));
        }
        let follows = listed.continued_in.unwrap_or(session_id);
        let open = self.state().sessions.contains_key(&session_id);
        if open {
            self.continuation(&client, session_id).await?;
            self.close(ticket, params).await?;
        }
        client
            .call(Request::SessionArchive(SessionArchiveParams {
                session_id: follows,
            }))
            .await
            .map_err(host_error)?;
        Ok(Reply::of(&json!({})))
    }

    async fn set_config_option(
        self: &Arc<Self>,
        ticket: Ticket,
        params: Value,
    ) -> Result<Reply, RpcError> {
        let request: SetConfigOptionRequest = parse(params)?;
        let session_id = session_id(&request.session_id)?;
        self.after(ticket, session_id, ANY_TIME, |before| {
            matches!(before.what, Arrival::Close | Arrival::Settles { .. })
        })
        .await?;
        self.held(session_id)?;
        let client = self.host(None).await?;
        // On the session the editor's works.
        self.refollow(&client, session_id).await?;
        self.usable(session_id)?;
        let asked = crate::wire::InitialOption {
            config_id: request.config_id,
            kind: request.kind,
            value: request.value,
        };
        let answering = self.answering(session_id);
        Ok(match self.set(&client, session_id, &asked).await {
            Ok(()) => {
                let config_options = self.options_now(&client, session_id).await;
                let options = Some(to_value(&config_options));
                Reply {
                    options: Some(Told { answering, options }),
                    ..Reply::of(&ConfigOptionsResponse { config_options })
                }
            }
            Err(refused) => Reply {
                options: Some(Told {
                    answering,
                    options: None,
                }),
                ..Reply::error(refused)
            },
        })
    }

    /// Give one of a session's options a value, as its person's own act.
    async fn set(
        &self,
        client: &Client,
        session_id: SessionId,
        asked: &crate::wire::InitialOption,
    ) -> Result<(), RpcError> {
        let options = self.options_now(client, session_id).await;
        let request = crate::options::request(
            &options,
            self.host_of(session_id),
            &asked.config_id,
            asked.kind.as_deref(),
            &asked.value,
        )?;
        client.call(request).await.map_err(host_error)?;
        // As it is now, and not as this left it: another client may have set it since.
        let snapshot = self.snapshot(client, session_id).await?;
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            session.settle(&snapshot);
        }
        Ok(())
    }

    /// The options of a session that is being opened, those the editor gives with it set first, in their order:
    /// one there is not, or that takes no such value, is passed over, which the editor sees in what is answered.
    async fn set_as_opened(
        &self,
        client: &Client,
        session_id: SessionId,
        given: Vec<crate::wire::InitialOption>,
    ) -> Vec<ConfigOption> {
        for asked in given {
            if let Err(error) = self.set(client, session_id, &asked).await {
                tracing::debug!(%session_id, option = %asked.config_id, error = %error.message,
                    "an option given with a session was passed over");
            }
        }
        self.options_now(client, session_id).await
    }

    /// Have what tells of a session's options and its title wait until an answer that does is sent.
    fn answering(self: &Arc<Self>, session_id: SessionId) -> Answering {
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            session.answering += 1;
        }
        Answering {
            adapter: Arc::clone(self),
            session_id,
        }
    }

    /// A session's options as they are. None where the host lists no model.
    async fn options_now(&self, client: &Client, session_id: SessionId) -> Vec<ConfigOption> {
        let chosen = (self.state().sessions.get(&session_id))
            .map(|session| session.chosen.clone())
            .unwrap_or_default();
        Self::models(client)
            .await
            .map_or_else(Vec::new, |listed| crate::options::of(&listed, &chosen))
    }

    /// The models the host lists, and what each takes.
    async fn models(client: &Client) -> Option<oath_protocol::command::ModelListResult> {
        match client.call(Request::ModelList(ModelListParams {})).await {
            Ok(Response::ModelList(listed)) => Some(listed),
            _ => None,
        }
    }

    /// Tell the editor a session's options and its title, each where it was told otherwise: another client of the
    /// same person's may have set them, or its agent have called it something.
    async fn show_settings(&self, client: &Client, session_id: SessionId) {
        let _telling = self.telling.lock().await;
        let title = {
            let mut state = self.state();
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return;
            };
            // Told once what is being answered is, by what follows the answer.
            if session.answering > 0 {
                return;
            }
            let is_news = match &session.told_title {
                Some(told) => *told != session.title,
                None => session.title.is_some(),
            };
            is_news.then(|| {
                session.told_title = Some(session.title.clone());
                session.title.clone()
            })
        };
        if let Some(title) = title {
            let title = title.map(|title| oath_core::text::reveal(&title).into_owned());
            self.update(
                session_id,
                SessionUpdate::SessionInfoUpdate {
                    title: Some(title),
                    updated_at: None,
                },
            )
            .await;
        }
        let Some(listed) = Self::models(client).await else {
            return;
        };
        let options = {
            let mut state = self.state();
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return;
            };
            let options = crate::options::of(&listed, &session.chosen);
            let now = to_value(&options);
            if session.answering > 0 || session.told_options.as_ref() == Some(&now) {
                return;
            }
            session.told_options = Some(now);
            options
        };
        self.update(
            session_id,
            SessionUpdate::ConfigOptionUpdate {
                config_options: options,
            },
        )
        .await;
    }

    /// `session/options`: the options a session would have, one that is new or the one named, which is read and
    /// neither opened nor changed.
    async fn options(self: &Arc<Self>, params: Value) -> Result<Reply, RpcError> {
        let request: SessionOptionsRequest = parse(params)?;
        let cwd = folder(&request.cwd)?;
        let named = request.session_id.as_deref().map(session_id).transpose()?;
        let client = self
            .host(Some(cwd.as_path()).filter(|cwd| cwd.is_dir()))
            .await?;
        let chosen = match named {
            Some(session_id) => self.chosen_of(&client, session_id, &cwd).await?,
            None => Chosen::default(),
        };
        Ok(Reply::of(&ConfigOptionsResponse {
            config_options: Self::models(&client)
                .await
                .map_or_else(Vec::new, |listed| crate::options::of(&listed, &chosen)),
        }))
    }

    /// What its person set of a session that works in `cwd`, whether it is open here or not.
    async fn chosen_of(
        &self,
        client: &Client,
        session_id: SessionId,
        cwd: &Path,
    ) -> Result<Chosen, RpcError> {
        // As it is opened, in the session a restore continued it in.
        let continues = listing(client, session_id)
            .await?
            .continued_in
            .unwrap_or(session_id);
        let here = |host: SessionId| {
            (self.state().sessions.values())
                .find(|session| session.host == host)
                .map(|session| (session.cwd.clone(), session.chosen.clone()))
        };
        let (works_in, chosen) = match here(continues) {
            Some((works_in, chosen)) => (named_folder(&works_in).map(|(at, _)| at), chosen),
            None => {
                let read = client
                    .call(Request::SessionAttach(SessionAttachParams {
                        session_id: continues,
                        cursor: None,
                    }))
                    .await
                    .map_err(host_error)?;
                let Response::SessionAttach(read) = read else {
                    return Err(mismatched("session.attach"));
                };
                // Read, and not followed.
                if here(continues).is_none() {
                    let _ = client
                        .call(Request::SessionDetach(SessionDetachParams {
                            session_id: continues,
                        }))
                        .await;
                }
                (
                    read.snapshot.session.workspace.clone().map(PathBuf::from),
                    Chosen::of(&read.snapshot),
                )
            }
        };
        if works_in.is_none() || works_in != named_folder(cwd).map(|(at, _)| at) {
            return Err(works_elsewhere(session_id, cwd));
        }
        Ok(chosen)
    }

    /// `session/set_title`: what its person calls a session, open here or not.
    async fn set_title(self: &Arc<Self>, params: Value) -> Result<Reply, RpcError> {
        let request: SetTitleRequest = parse(params)?;
        let session_id = session_id(&request.session_id)?;
        let client = self.host(None).await?;
        let title = self
            .call_it(&client, session_id, Some(request.title))
            .await?
            .unwrap_or_default();
        Ok(Reply::of(&SetTitleResponse { title }))
    }

    /// Call a session `title`, or with none leave it to its agent: what it is called now.
    async fn call_it(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
        title: Option<String>,
    ) -> Result<Option<String>, RpcError> {
        // The one its conversation goes on in is the one that is listed.
        let is_open = self.state().sessions.contains_key(&session_id);
        let host = if is_open {
            self.refollow(client, session_id).await?;
            self.usable(session_id)?
        } else {
            listing(client, session_id)
                .await?
                .continued_in
                .unwrap_or(session_id)
        };
        let Response::SessionSetTitle(set) = client
            .call(Request::SessionSetTitle(
                oath_protocol::command::SessionSetTitleParams {
                    session_id: host,
                    title,
                },
            ))
            .await
            .map_err(host_error)?
        else {
            return Err(mismatched("session.set_title"));
        };
        Ok(set.title)
    }

    // ---- prompts ----------------------------------------------------------------

    async fn prompt(
        self: &Arc<Self>,
        ticket: Ticket,
        params: Value,
    ) -> Result<PromptResponse, RpcError> {
        let request: PromptRequest = parse(params)?;
        let session_id = session_id(&request.session_id)?;
        // After what came first: a close, an opening or an option until it is answered, and a
        // prompt until its session knows of it, so that words are said in the order they were sent.
        self.after(ticket, session_id, ANY_TIME, |before| match before.what {
            Arrival::Close | Arrival::Settles { .. } => true,
            Arrival::Prompt => !before.is_known,
            Arrival::Other => false,
        })
        .await?;
        let folder = self
            .state()
            .sessions
            .get(&session_id)
            .map(|session| session.cwd.clone())
            .ok_or_else(|| not_open(session_id))?;
        let Prompted {
            text,
            mut attachments,
            gifts,
            links,
        } = prompt_content(&request.prompt, &folder)?;
        if text.trim().is_empty() && attachments.is_empty() && gifts.is_empty() {
            return Err(RpcError::invalid_params("a prompt says something"));
        }
        // A command that takes no file is not done without the one given with it, which nobody would know.
        // A file of the folder's that is linked is words to an agent program, which can read it there.
        if let Some(command) = crate::commands::taking_no_file(&text)
            && !(attachments.is_empty() && gifts.is_empty() && (!links || command == "tell"))
        {
            return Err(RpcError::invalid_params(format!(
                "/{command} takes no file or picture, and nothing was done: write it by itself, and \
                 send what you attached with a message"
            )));
        }
        // What is asked of the session itself, which also one whose folder is gone answers.
        if let Some(asked) = crate::commands::of_session(&text) {
            let asked = asked?;
            // What only says how it is holds nothing up; what comes after any other is said to the session it
            // leaves.
            if matches!(
                asked,
                OfSession::Status | OfSession::Usage | OfSession::Context
            ) {
                self.is_known_of(ticket);
            }
            return self.asked_of_session(ticket, session_id, asked).await;
        }
        // A session whose folder is gone is read only: no prompt, and no
        // undo or redo, which would write into it.
        self.writable(session_id)?;
        // Undo and redo, the person's, never sent as their words.
        if let Some(command) = crate::undo::command(&text) {
            return self.undo(ticket, session_id, command?).await;
        }
        // What the person tells an agent program at work, likewise.
        for name in ["/tell", "/programs"] {
            if let Some(rest) = crate::undo::after(&text, name) {
                return self.ask_of_programs(session_id, name, rest).await;
            }
        }
        if let Some(rest) = crate::undo::after(&text, crate::kept::NAME) {
            self.is_known_of(ticket);
            return self.ask_of_processes(session_id, rest).await;
        }
        if let Some(rest) = crate::undo::after(&text, "/proposals") {
            return self.ask_of_proposals(session_id, rest).await;
        }
        if let Some(rest) = crate::undo::after(&text, "/waiting") {
            if !rest.trim().is_empty() {
                return Err(RpcError::invalid_params("/waiting takes nothing after it"));
            }
            self.is_known_of(ticket);
            return self.show_waiting(session_id).await;
        }
        if let Some(rest) = crate::undo::after(&text, "/servers") {
            let asked = crate::waiting::of_servers(rest).map_err(RpcError::invalid_params)?;
            self.is_known_of(ticket);
            return self.ask_of_servers(session_id, asked).await;
        }
        if let Some(rest) = crate::undo::after(&text, "/browser") {
            if !rest.trim().is_empty() {
                return Err(RpcError::invalid_params("/browser takes nothing after it"));
            }
            self.is_known_of(ticket);
            return self.show_browser(session_id).await;
        }
        let (text, saying) = saying(&text)?;
        // One of the commands offered, an MCP prompt the person invokes
        // with their words after `--`.
        let (text, integration_prompt) = match oath_protocol::prompt_command::parse(&text) {
            Some(Ok((invoked, words))) => (words, Some(invoked)),
            Some(Err(why)) => return Err(RpcError::invalid_params(why)),
            None => (text, None),
        };
        let client = self.host(None).await?;
        // To the session the editor's works in, as the host says it now.
        self.held(session_id)?;
        self.refollow(&client, session_id).await?;
        let host = self.usable(session_id)?;
        let (done, ended) = oneshot::channel();
        let serial = ticket;
        {
            let mut state = self.state();
            let cancelled =
                (state.arrived.get(&ticket)).is_some_and(|arrived| *arrived.cancelled.borrow());
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return Err(not_open(session_id));
            };
            if session.undoing {
                return Err(RpcError::invalid_params(
                    "an undo is already running in this session",
                ));
            }
            let mut prompt = Prompt::new(text.clone(), done);
            prompt.for_next = saying == Saying::Next;
            prompt.serial = ticket;
            // Cancelled while it was read: nothing of it is sent.
            if cancelled {
                return Ok(PromptResponse {
                    stop_reason: StopReason::Cancelled,
                });
            }
            // With a turn at work, or a prompt that is to start one, it is
            // said to that, or waits for it to end.
            if session.prompt.is_some() || session.at_work.is_some() {
                session.beside.push(prompt);
            } else {
                session.prompt = Some(prompt);
            }
        }
        self.is_known_of(ticket);
        let me = Arc::clone(self);
        tokio::spawn(async move {
            // What the person gave is the host's before the words that go
            // with it; a cancel meanwhile ends the prompt with nothing sent.
            let asks = Asking {
                adapter: Arc::clone(&me),
                session_id,
                serial,
            };
            match crate::giving::give(&client, host, gifts, &asks).await {
                Ok(given) => attachments.extend(given),
                Err(error) => {
                    me.finish(session_id, serial, Err(error));
                    return;
                }
            }
            if !me
                .is_prompts_turn(
                    &client,
                    (session_id, host, serial),
                    &SessionSayParams {
                        session_id: host,
                        text: text.clone(),
                        attachments: attachments.clone(),
                        integration_prompt: integration_prompt.clone(),
                        now: saying == Saying::ToTurn { now: true },
                    },
                )
                .await
            {
                return;
            }
            me.after_cancelling(session_id).await;
            if me.cancelled(session_id, serial) {
                me.finish(session_id, serial, Ok(StopReason::Cancelled));
                return;
            }
            // Answered when the turn ends or stops to wait for a person; the
            // turn's ending, read from its frames, is what ends the prompt.
            let sent = client
                .call(Request::SessionPrompt(SessionPromptParams {
                    session_id: host,
                    text,
                    attachments,
                    integration_prompt,
                    // The person watches it in their editor, which can
                    // cancel it.
                    intent: Some(oath_protocol::dto::TurnIntent::Interactive),
                }))
                .await;
            let mut state = me.state();
            // The answer is this prompt's only while this prompt is the
            // session's: one that arrives after the turn ended it and the
            // editor sent another belongs to no prompt now.
            if let Some(session) = state.sessions.get_mut(&session_id)
                && session.prompt.as_ref().is_some_and(|p| p.serial == serial)
            {
                match sent {
                    Ok(Response::SessionPrompt(result)) => session.prompt_recorded(result.cursor),
                    Ok(_) => session.finish_prompt(Err(mismatched("session.prompt"))),
                    Err(error) => session.finish_prompt(Err(host_error(error))),
                }
            }
        });
        let ending = ended
            .await
            .map_err(|_| RpcError::internal("the prompt was abandoned"))?;
        // A turn may have reached a server and listed its prompts.
        if let Ok(client) = self.host(None).await {
            self.offer_commands(&client, session_id).await;
        }
        self.learns_access(ending.as_ref().map(|_| ()));
        ending.map(|stop_reason| PromptResponse { stop_reason })
    }

    /// Whether the prompt `serial` is to start a turn now, being the session's
    /// prompt: at once where nothing else works, and else once what does has
    /// ended. Not where the turn at work has it, `said` to it, or it is over.
    async fn is_prompts_turn(
        &self,
        client: &Client,
        (session_id, host, serial): (SessionId, SessionId, u64),
        said: &SessionSayParams,
    ) -> bool {
        loop {
            let step = match self.state().sessions.get_mut(&session_id) {
                Some(session) if session.host == host => session.step(serial),
                _ => Step::Over,
            };
            match step {
                Step::Start => return true,
                Step::Over => return false,
                Step::Wait => {}
                Step::Say => match client.call(Request::SessionSay(said.clone())).await {
                    Ok(Response::SessionSay(result)) if result.said_to != SaidTo::Nobody => {
                        let taken_back = {
                            let mut state = self.state();
                            state
                                .sessions
                                .get_mut(&session_id)
                                .map_or(result.cursor, |session| {
                                    session.said_to_turn(serial, result.cursor)
                                })
                        };
                        self.take_back(client, host, taken_back).await;
                        return false;
                    }
                    // The turn has not started yet, or has just ended.
                    Ok(_) => {
                        if let Some(session) = self.state().sessions.get_mut(&session_id) {
                            session.nobody_works();
                        }
                    }
                    // A host older than turns that hear anything: it waits for
                    // the one at work to end.
                    Err(error) if error.is_unknown_method() => {
                        if let Some(session) = self.state().sessions.get_mut(&session_id)
                            && let Some(prompt) = session.prompt_named(serial)
                        {
                            prompt.for_next = true;
                        }
                    }
                    Err(error) => {
                        self.finish(session_id, serial, Err(host_error(error)));
                        return false;
                    }
                },
            }
            tokio::time::sleep(LOOKED_AGAIN).await;
        }
    }

    /// End `session_id`'s prompt `serial` with `ending`, while it is still its prompt.
    fn finish(&self, session_id: SessionId, serial: u64, ending: Result<StopReason, RpcError>) {
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            if session.prompt.as_ref().is_some_and(|p| p.serial == serial) {
                session.finish_prompt(ending);
            } else if let Some(prompt) = session.take_beside(serial) {
                prompt.ends(ending);
            }
        }
    }

    /// Whether the editor cancelled `session_id`'s prompt `serial`, or it is over.
    fn cancelled(&self, session_id: SessionId, serial: u64) -> bool {
        self.state()
            .sessions
            .get_mut(&session_id)
            .and_then(|session| session.prompt_named(serial))
            .is_none_or(|prompt| prompt.cancelled)
    }

    /// Do what a cancel of the editor's, already marked, asks of the host.
    pub(crate) async fn cancel(self: &Arc<Self>, meant: Meant) {
        let session_id = match meant {
            Meant::Child(session_id, child) => return self.cancel_child(session_id, child).await,
            Meant::Session(session_id) => {
                let going = {
                    let mut state = self.state();
                    state.sessions.get_mut(&session_id).map(|session| {
                        let turn = (session.prompt.as_ref())
                            .and_then(|prompt| prompt.turn)
                            .or(session.at_work);
                        let works = session.works();
                        (session.host, works.then_some(turn), session.take_back_all())
                    })
                };
                if let Some((host, works, said)) = going
                    && (works.is_some() || !said.is_empty())
                    && let Ok(client) = self.host(None).await
                {
                    if let Some(turn) = works {
                        self.stop_on_host(&client, host, turn).await;
                    }
                    self.take_back(&client, host, said).await;
                }
                session_id
            }
            Meant::Prompt(session_id, ticket) => {
                // Its own turn, and no other: one it is still to begin is stopped as it does. One said
                // to a turn at work, or that waits for one to end, is taken back alone.
                let going = {
                    let mut state = self.state();
                    state.sessions.get_mut(&session_id).map(|session| {
                        let turn = session.turn_of(ticket);
                        (session.host, turn, session.take_back(ticket))
                    })
                };
                if let Some((host, turn, said)) = going
                    && (turn.is_some() || said.is_some())
                    && let Ok(client) = self.host(None).await
                {
                    if turn.is_some() {
                        self.stop_on_host(&client, host, turn).await;
                    }
                    self.take_back(&client, host, said).await;
                }
                session_id
            }
        };
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            session.cancelling = session.cancelling.saturating_sub(1);
        }
    }

    /// Have the host stop what `child`, of `session_id`'s, does: its state says so once it has.
    async fn cancel_child(self: &Arc<Self>, session_id: SessionId, child: Child) {
        let request = match child {
            Child::Agent(agent_id) => {
                Request::AgentCancel(oath_protocol::command::AgentCancelParams {
                    session_id: self.host_of(session_id),
                    agent_id,
                })
            }
            Child::Program(program_task_id) => {
                Request::ProgramTaskCancel(oath_protocol::command::ProgramTaskCancelParams {
                    program_task_id,
                })
            }
        };
        let Ok(client) = self.host(None).await else {
            return;
        };
        if let Err(error) = client.call(request).await {
            tracing::warn!(%child, %error, "the host did not take the editor's cancel");
        }
    }

    /// Wait until the host has answered each cancel of `session_id`'s that came first.
    async fn after_cancelling(&self, session_id: SessionId) {
        while (self.state().sessions.get(&session_id)).is_some_and(|session| session.cancelling > 0)
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Have the host take back what was said to turns of its session `host`, each of `said` by where
    /// it is recorded: no turn answers it, and one that does is stopped.
    async fn take_back(
        &self,
        client: &Client,
        host: SessionId,
        said: impl IntoIterator<Item = EventCursor>,
    ) {
        for message in said {
            self.cancel_on_host(client, host, None, Some(message)).await;
        }
    }

    /// Have the host stop what is at work in its `session_id`: `turn` where it is known, and none
    /// begun since, or whatever works.
    async fn stop_on_host(&self, client: &Client, session_id: SessionId, turn: Option<TurnId>) {
        self.cancel_on_host(client, session_id, turn, None).await;
    }

    async fn cancel_on_host(
        &self,
        client: &Client,
        session_id: SessionId,
        turn: Option<TurnId>,
        message: Option<EventCursor>,
    ) {
        if let Err(error) = client
            .call(Request::SessionCancel(SessionCancelParams {
                session_id,
                reason: Some("cancelled in the editor".to_owned()),
                turn_id: turn,
                message,
            }))
            .await
        {
            tracing::warn!(%session_id, %error, "the host did not take the editor's cancel");
        }
    }

    // ---- the host -----------------------------------------------------------------

    /// The connection to the daemon, made if there is none: the daemon
    /// started near `near`, the folder the first session works in, if none
    /// serves. A connection made again attaches every held session from the
    /// last position it was shown, which every other request waits for: one of a
    /// session that is not attached yet would be told of what is new of it ahead of
    /// what it missed.
    pub(crate) async fn host(
        self: &Arc<Self>,
        near: Option<&Path>,
    ) -> Result<Arc<Client>, RpcError> {
        let mut held = loop {
            let held = self.host.lock().await;
            let Some(met) = held.as_ref() else {
                break held;
            };
            let (client, mut attaches) = (Arc::clone(&met.client), met.attaches.clone());
            if attaches.has_changed().is_err() {
                return Ok(client);
            }
            drop(held);
            while attaches.changed().await.is_ok() {}
            // It may have been lost meanwhile.
        };
        let name = self
            .state()
            .client_name
            .clone()
            .unwrap_or_else(|| CLIENT_NAME.to_owned());
        let (client, events) =
            self.connector.connect(&name, near).await.map_err(|why| {
                RpcError::internal(format!("the host could not be reached: {why}"))
            })?;
        let client = Arc::new(client);
        let again: Vec<SessionId> = (self.state().sessions.values_mut())
            .map(|session| {
                session.meets_a_host();
                session.id
            })
            .collect();
        let (attaching, mut attaches) = tokio::sync::watch::channel(());
        *held = Some(Met {
            client: Arc::clone(&client),
            attaches: attaches.clone(),
        });
        drop(held);
        tokio::spawn(pump(Weak::clone(&self.me), Arc::clone(&client), events));
        // Of its own, so that it is done also where whoever connected is cancelled.
        let (me, by) = (Arc::clone(self), Arc::clone(&client));
        tokio::spawn(async move {
            me.attach_again(&by, again).await;
            drop(attaching);
        });
        while attaches.changed().await.is_ok() {}
        Ok(client)
    }

    /// Attach each of `again`, the sessions there were, by `client`, a connection just made.
    async fn attach_again(self: &Arc<Self>, client: &Arc<Client>, again: Vec<SessionId>) {
        for session_id in again {
            let alone = self.alone(session_id).await;
            let of_before = (self.state().sessions.get(&session_id))
                .map(|session| (session.cwd.clone(), session.cursor));
            // One that was closed since is not.
            let Some((cwd, cursor)) = of_before else {
                continue;
            };
            // What happened while the connection was down is history the
            // editor has not seen, so it is shown, and shown before the
            // request that connected again goes on: a prompt sent while its
            // session's replay was still arriving would have its own message
            // taken for history and shown again (found, whose extra listener on
            // the daemon's ledger moved the race's timing). Its questions are
            // put to the editor after.
            let attached = (self.attach_alone(alone, client, session_id, cwd, cursor, true)).await;
            let shown = attached.is_ok();
            // Where it ends before what was shown of it, it was put back to an earlier time with the host's store.
            if let (Ok(snapshot), Some(cursor)) = (&attached, cursor)
                && snapshot.cursor.is_before(cursor)
            {
                let notice = Notice {
                    severity: "warning",
                    title: "This session is as it was in a backup that was restored".to_owned(),
                    description: Some(
                        "What came after that is still shown here, and is in it no more: open the session \
                         again to see it as it is"
                            .to_owned(),
                    ),
                };
                self.tell(session_id, notice).await;
                if let Some(session) = self.state().sessions.get_mut(&session_id) {
                    session.cursor = Some(snapshot.cursor);
                }
            }
            // Its editor's servers are held in the host's memory alone, which another has none of.
            let servers = (self.state().sessions.get(&session_id))
                .and_then(|session| Some((session.host, session.servers.clone()?)));
            if shown && let Some((host, servers)) = servers {
                let _ = self.offer(client, host, servers).await;
            }
            // Followed again: a restore made while the connection was down
            // continues the conversation elsewhere.
            if shown && let Err(error) = self.refollow(client, session_id).await {
                tracing::warn!(%session_id, error = %error.message, "the session's continuation could not be read");
            }
            if shown {
                // How each child is, which nobody could say meanwhile.
                let now = (self.state().sessions.get_mut(&session_id))
                    .filter(|session| session.untold.is_none())
                    .map(Session::children_now)
                    .unwrap_or_default();
                for effect in now {
                    self.apply(client, session_id.into(), effect).await;
                }
                let me = Arc::clone(self);
                let client = Arc::clone(client);
                tokio::spawn(async move {
                    me.show_settings(&client, session_id).await;
                    me.present_waiting(&client, session_id).await;
                    // And what a host that stopped left unknown.
                    me.looking_again(client, session_id).await;
                });
            }
        }
    }

    /// The connection was lost: every prompt in flight ends in an error, as
    /// does any replay being waited for; the next request connects again.
    async fn lost(self: &Arc<Self>, client: &Arc<Client>) {
        // What it was replaying comes no more, whichever connection is the one now.
        let by = Arc::as_ptr(client) as usize;
        for session in self.state().sessions.values_mut() {
            session.replay.take_if(|replay| replay.by == by);
        }
        let unknown: Vec<(SessionId, Effect)> = {
            // Held until what waited for this one has ended: a request that connects again meanwhile begins what it
            // waits for over the next, which is not to end with this.
            let mut held = self.host.lock().await;
            // One that was let go of already, or that another took the place of, ends nothing more.
            if !(held.as_ref()).is_some_and(|met| Arc::ptr_eq(&met.client, client)) {
                return;
            }
            *held = None;
            let mut state = self.state();
            for session in state.sessions.values_mut() {
                session.finish_all(&Err(RpcError::internal(
                    "the connection to the host was lost; the turn goes on there",
                )));
                session.replay = None;
                session.nothing_is_presented();
            }
            (state.sessions.values())
                .filter(|session| session.untold.is_none())
                .flat_map(|session| {
                    (session.children_unknown().into_iter()).map(|effect| (session.id, effect))
                })
                .collect()
        };
        for (session_id, effect) in unknown {
            self.apply(client, session_id.into(), effect).await;
        }
    }

    // ---- frames -------------------------------------------------------------------

    async fn on_frame(self: &Arc<Self>, client: &Arc<Client>, frame: EventFrame) {
        // The host is stopping: this connection takes no more work, so the next
        // request connects again, to whichever host serves then.
        if frame.event == oath_protocol::event_name::PublicEvent::DaemonStopping {
            self.lost(client).await;
            return;
        }
        if frame.event == oath_protocol::event_name::PublicEvent::DaemonConfigurationChanged {
            self.configuration_changed(client, &frame).await;
            self.access_changed();
            return;
        }
        // What an integration offers a person is offered, or no more, as it is let run, stopped or asked.
        if frame.event == oath_protocol::event_name::PublicEvent::ExtensionListChanged {
            // Many come at once, as a server that lists much does: looked up once, beside what else comes.
            if !std::mem::replace(&mut self.state().offers, true) {
                let (me, client) = (Arc::clone(self), Arc::clone(client));
                tokio::spawn(async move { me.offer_everywhere(&client).await });
            }
            return;
        }
        let Some(host) = frame.session_id else {
            return;
        };
        // Each editor's session working in the frame's session, named as
        // the editor names it.
        let effects: Vec<(SessionId, Vec<Effect>)> = {
            let mut state = self.state();
            state
                .sessions
                .values_mut()
                .filter(|session| session.host == host)
                .filter_map(|session| {
                    let effects = session.takes(&frame);
                    // The editor is told of a session after the answer that opens it.
                    if let Some(untold) = &mut session.untold {
                        untold.extend(effects);
                        return None;
                    }
                    Some((session.id, effects))
                })
                .collect()
        };
        for (session_id, effects) in effects {
            for effect in effects {
                self.apply(client, session_id.into(), effect).await;
            }
        }
    }

    /// The person's configuration files say something new, or were taken up: said once, in a session the
    /// editor has open.
    async fn configuration_changed(&self, client: &Client, frame: &EventFrame) {
        let Ok(changed) =
            serde_json::from_value::<oath_protocol::dto::ConfigurationChanged>(frame.data.clone())
        else {
            return;
        };
        let session = {
            let state = self.state();
            let works = state.sessions.values().find(|session| session.works());
            works
                .or_else(|| state.sessions.values().next())
                .map(|session| session.id)
        };
        let Some(session_id) = session else { return };
        let title = if changed.taken {
            "oath goes by your changed settings from the next turn on".to_owned()
        } else {
            format!(
                "Your settings changed since oath read them: {}",
                changed.restart
            )
        };
        let notice = Notice {
            severity: "info",
            title,
            description: None,
        };
        self.tell(session_id, notice).await;
        // What may be chosen, and the level used where none is, are the configuration's.
        let open: Vec<SessionId> = (self.state().sessions.values())
            .filter(|session| session.untold.is_none())
            .map(|session| session.id)
            .collect();
        for session_id in open {
            self.show_settings(client, session_id).await;
        }
    }

    /// Open `address` for the session's person where their editor opens pages, saying `message`: the name
    /// it is opened under, by which its end is told. Whether they opened it or not, whoever asked goes on.
    async fn open_a_page(
        self: &Arc<Self>,
        place: impl Into<Place>,
        address: &str,
        message: &str,
    ) -> Option<String> {
        if !self.state().opens_pages {
            return None;
        }
        let id = oath_core::ids::EventId::generate().to_string();
        let page = json!({
            "sessionId": place.into().to_string(),
            "mode": "url",
            "elicitationId": id,
            "url": address,
            "message": message,
        });
        // Answered as they agree to open it, which says nothing of what they did there.
        let (_, _answer) = self.peer.request("elicitation/create", page).await;
        Some(id)
    }

    /// The page opened under `id` is done with.
    async fn page_is_over(&self, id: &str) {
        let over = json!({ "elicitationId": id });
        self.peer.notify("elicitation/complete", over).await;
    }

    async fn apply(self: &Arc<Self>, client: &Arc<Client>, place: Place, effect: Effect) {
        // One of a child's is shown in that one, and is of the session in all else.
        let (place, effect) = match effect {
            Effect::Of(child, effect) => (
                Place {
                    child: Some(child),
                    ..place
                },
                *effect,
            ),
            effect => (place, effect),
        };
        let session_id = place.session;
        match effect {
            Effect::Of(..) => tracing::error!("a child of a child's is shown by its own name"),
            Effect::Update(update) => self.update(place, update).await,
            Effect::Settings => self.show_settings(client, session_id).await,
            Effect::Called {
                operation,
                tool,
                arguments,
                whose,
                otherwise,
            } => {
                // Read to say what the call does, and given whole where that is not too long: of a history,
                // as its results are, no more than it may give back.
                let room = (self.state().sessions.get(&session_id))
                    .map_or(0, |session| session.room_for_a_result());
                let most = MOST_ARGUMENTS.min(room as u64);
                let read = read_whole(client, arguments, most).await;
                let size = read.as_ref().map_or(0, Vec::len);
                let read = read.and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
                if let Some(session) = self.state().sessions.get_mut(&session_id) {
                    session.gives_back(size as u64);
                }
                let call = match (read, self.state().at(place)) {
                    (Some(arguments), Some(session)) => {
                        let call = session.describe(operation, &tool, Some(arguments), &whose);
                        ToolCall {
                            raw_input: call.raw_input.filter(|_| size <= MOST_EMBEDDED),
                            ..call
                        }
                    }
                    _ => otherwise,
                };
                self.update(place, SessionUpdate::ToolCall(call)).await;
            }
            Effect::Completed {
                tool_call_id,
                mut content,
                artifacts,
                creates,
                whole,
                raw_output,
            } => {
                let cwd = self.state().at(place).map(|s| s.cwd.clone());
                let mut changed = Vec::new();
                if let Some(cwd) = cwd {
                    for artifact in artifacts {
                        let (diff, lines) = self.diff(client, artifact, &cwd, creates).await;
                        content.extend(diff);
                        changed.extend(lines);
                    }
                }
                // What is kept apart by an address only this host opens goes with it, where it is not
                // too long.
                let room = (self.state().sessions.get(&session_id))
                    .map_or(0, |session| session.room_for_a_result());
                if let Some(whole) = whole
                    && let Some((text, false)) =
                        read_text(client, whole, MOST_EMBEDDED.min(room)).await
                {
                    if let Some(session) = self.state().sessions.get_mut(&session_id) {
                        session.gives_back(text.len() as u64);
                    }
                    content.push(ToolCallContent::Content {
                        content: ContentBlock::Resource {
                            resource: crate::wire::EmbeddedBlob {
                                uri: format!("artifact://{whole}"),
                                mime_type: Some("text/plain".to_owned()),
                                text: Some(text),
                                blob: None,
                            },
                        },
                    });
                }
                self.update(
                    place,
                    SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                        tool_call_id,
                        status: Some(ToolCallStatus::Completed),
                        content: Some(content),
                        locations: (!changed.is_empty()).then_some(changed),
                        raw_output,
                    }),
                )
                .await;
            }
            Effect::Stored {
                artifact,
                preview,
                streamed,
                message_id,
                user,
            } => {
                let text = match read_text(client, artifact, MAX_MESSAGE_BYTES).await {
                    Some((mut text, cut)) => {
                        if cut {
                            text.push_str("\n\n(cut short here; the whole is artifact ");
                            text.push_str(&artifact.to_string());
                            text.push(')');
                        }
                        text
                    }
                    None => preview,
                };
                let update = if user {
                    Some(SessionUpdate::UserMessageChunk {
                        content: ContentBlock::text(text),
                        message_id: Some(message_id),
                    })
                } else {
                    session::rest_of(&text, &streamed, message_id)
                };
                if let Some(update) = update {
                    self.update(place, update).await;
                }
            }
            Effect::Display {
                tool_call_id,
                operation,
                shown,
            } => {
                let content = match shown {
                    translate::Shown::Image {
                        artifact,
                        mime_type,
                        size,
                        otherwise,
                    } => match read_bytes(client, artifact, size, translate::MAX_IMAGE_BYTES).await
                    {
                        Some(bytes) => {
                            use base64::Engine as _;
                            vec![ToolCallContent::Content {
                                content: ContentBlock::Image {
                                    data: base64::engine::general_purpose::STANDARD.encode(bytes),
                                    mime_type,
                                },
                            }]
                        }
                        None => otherwise,
                    },
                    translate::Shown::Content { content, .. } => embedded(client, content).await,
                };
                let all = self
                    .state()
                    .at(place)
                    .and_then(|session| session.displayed(operation, content));
                if let Some(all) = all {
                    self.update(
                        place,
                        SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                            tool_call_id,
                            status: None,
                            content: Some(all),
                            ..ToolCallUpdate::default()
                        }),
                    )
                    .await;
                }
            }
            Effect::Prints { operation, rest } => {
                let me = Weak::clone(&self.me);
                tokio::spawn(async move {
                    let mut rest = rest;
                    loop {
                        tokio::time::sleep(rest).await;
                        let Some(me) = me.upgrade() else { return };
                        let now = std::time::Instant::now();
                        let prints = (me.state().at(place)).map_or(Prints::Nothing, |session| {
                            session.prints(operation, now, true)
                        });
                        match prints {
                            Prints::After(longer) => rest = longer,
                            Prints::Nothing => return,
                            Prints::Now(content) => {
                                let update = ToolCallUpdate {
                                    tool_call_id: operation.to_string(),
                                    content: Some(content),
                                    ..ToolCallUpdate::default()
                                };
                                let update = SessionUpdate::ToolCallUpdate(update);
                                return me.update(place, update).await;
                            }
                        }
                    }
                });
            }
            Effect::Present(question) => self.present(client, place, question).await,
            Effect::PresentSignIn(ask) => self.present_sign_in(client, place, ask).await,
            Effect::Withdraw(request) => self.withdraw(request).await,
            Effect::Over(prompt, ending) => prompt.ends(ending),
            Effect::Shortened { id, kept } => {
                if !self.state().compactions {
                    return;
                }
                let kept = read_whole(client, kept, MOST_ARGUMENTS).await;
                let summary = kept
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                    .map(|kept| vec![ContentBlock::text(kept_words(&kept))])
                    .unwrap_or_default();
                let update = SessionUpdate::CompactionUpdate {
                    compaction_id: id,
                    status: "completed",
                    summary,
                };
                self.update(place, update).await;
            }
            Effect::Ask(ask) => Arc::clone(self).asking(session_id, ask).await,
            Effect::Tell(title) => {
                let notice = Notice {
                    severity: "info",
                    title,
                    description: None,
                };
                self.tell(place, notice).await;
            }
            Effect::PageOver(id) => self.page_is_over(&id).await,
            Effect::Look => {
                tokio::spawn(Arc::clone(self).looking_again(Arc::clone(client), session_id));
            }
            Effect::Stop(turn) => {
                let host = self.host_of(session_id);
                self.stop_on_host(client, host, Some(turn)).await;
            }
            Effect::Given { file, message_id } => {
                let room = {
                    let state = self.state();
                    let session = state.sessions.get(&session_id);
                    session::MOST_GIVEN
                        .saturating_sub(session.map_or(0, |session| session.given_back))
                };
                let (content, size) = given(client, &file, room.min(LARGEST_GIVEN)).await;
                if let Some(session) = self.state().sessions.get_mut(&session_id) {
                    session.given_back += size;
                }
                self.update(
                    place,
                    SessionUpdate::UserMessageChunk {
                        content,
                        message_id: Some(message_id),
                    },
                )
                .await;
            }
        }
    }

    /// Tell the editor `update` of a session it has open; nothing of one it has closed.
    pub(crate) async fn update(&self, place: impl Into<Place>, update: SessionUpdate) {
        let place = place.into();
        let names_plans = {
            let state = self.state();
            if !state.sessions.contains_key(&place.session) {
                return;
            }
            state.names_plans
        };
        let update = match update {
            SessionUpdate::Plan { entries } if names_plans => SessionUpdate::PlanUpdate {
                plan: crate::wire::NamedPlan {
                    kind: "items",
                    plan_id: "plan",
                    entries,
                },
            },
            update => update,
        };
        self.peer
            .notify(
                "session/update",
                to_value(&SessionNotification {
                    session_id: place.to_string(),
                    update,
                }),
            )
            .await;
    }

    /// Tell the person what is so: as a notice where the editor shows one, and else in a message.
    async fn tell(&self, place: impl Into<Place>, notice: Notice) {
        let place = place.into();
        tracing::info!(session_id = %place, title = %notice.title, description = ?notice.description, "notice");
        let update = if self.state().notices {
            SessionUpdate::Notice {
                severity: notice.severity.to_owned(),
                title: notice.title,
                description: notice.description,
            }
        } else {
            let more = (notice.description).map_or_else(String::new, |more| format!(". {more}"));
            SessionUpdate::AgentMessageChunk {
                content: ContentBlock::text(format!("[{}{more}]", notice.title)),
                message_id: None,
            }
        };
        self.update(place, update).await;
    }

    /// Put each of `waits` to the session's person that they were not told of and did not put off, and
    /// where they are the `latest` there are, take back what waits no more.
    async fn put_to_them(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
        gathered: Gathered,
        latest: bool,
    ) {
        let Gathered { waits, unknown } = gathered;
        let (new, over, forms) = {
            let mut state = self.state();
            let forms = state.forms;
            let State {
                sessions, put_off, ..
            } = &mut *state;
            let Some(session) = sessions.get_mut(&session_id) else {
                return;
            };
            let over: Vec<i64> = (session.waits)
                .extract_if(|key, _| {
                    latest
                        && !waits.iter().any(|one| one.key == *key)
                        && !unknown.iter().any(|of| key.starts_with(of))
                })
                .filter_map(|(_, request)| request)
                .collect();
            let new: Vec<Waits> = waits
                .into_iter()
                .filter(|one| !session.waits.contains_key(&one.key))
                .filter(|one| !put_off.has(&session.cwd, &one.key))
                .collect();
            for one in &new {
                session.waits.insert(one.key.clone(), None);
            }
            (new, over, forms)
        };
        for request in over {
            self.withdraw(request).await;
        }
        for one in new {
            let Some(one) = self.show_first(client, session_id, one).await else {
                continue;
            };
            if forms && one.has_answers() {
                self.ask_by_form(session_id, one).await;
            } else {
                self.say(session_id, one.message()).await;
            }
        }
    }

    /// Tell the session's person of each of `servers` that did not start, once for each why.
    async fn tell_of_servers(
        &self,
        session_id: SessionId,
        servers: &[oath_protocol::command::OfferedServerEntry],
    ) {
        for server in servers {
            let (Some(id), Some(why), false) = (server.extension_id, &server.failed, server.runs)
            else {
                continue;
            };
            let is_new = (self.state().sessions.get_mut(&session_id))
                .is_some_and(|session| session.told_failed.insert((id, why.clone())));
            if is_new {
                let notice = Notice {
                    severity: "warning",
                    title: format!(
                        "Your editor's MCP server `{}` did not start",
                        oath_core::text::reveal(&server.name)
                    ),
                    description: Some(format!(
                        "{}. `/servers` says what it is, and what you may let it do",
                        oath_core::text::reveal(why.trim_end_matches('.'))
                    )),
                };
                self.tell(session_id, notice).await;
            }
        }
    }

    /// Tell the editor what the session has used, as this knows it.
    async fn show_usage(&self, session_id: SessionId) {
        let usage = (self.state().sessions.get_mut(&session_id)).and_then(|s| s.spent.update());
        if let Some(usage) = usage {
            self.update(session_id, usage).await;
        }
    }

    /// Say `text` as the agent says a thing.
    async fn say(&self, session_id: SessionId, text: String) {
        let update = SessionUpdate::AgentMessageChunk {
            content: ContentBlock::text(text),
            message_id: None,
        };
        self.update(session_id, update).await;
    }

    /// Put `one` to the session's person as a form, and do what they answer, whenever that is.
    async fn ask_by_form(self: &Arc<Self>, session_id: SessionId, one: Waits) {
        let form = one.form(&session_id.to_string());
        let (request, answer) = self.peer.request("elicitation/create", form).await;
        let is_still = {
            let mut state = self.state();
            (state.sessions.get_mut(&session_id))
                .and_then(|session| session.waits.get_mut(&one.key))
                .map(|asked| *asked = Some(request))
                .is_some()
        };
        if !is_still {
            self.withdraw(request).await;
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let answered = answer.await.ok().and_then(Result::ok);
            let cwd = {
                let mut state = me.state();
                let Some(session) = state.sessions.get_mut(&session_id) else {
                    return;
                };
                let Some(asked) = session.waits.get_mut(&one.key) else {
                    return;
                };
                *asked = None;
                session.cwd.clone()
            };
            match one.said(answered.as_ref()) {
                Said::Chose(choice) => me.does(session_id, &one.key, &choice).await,
                Said::NotNow => me.state().put_off.put(&cwd, &one.key),
                Said::Nothing => {}
            }
        });
    }

    /// Have the host do what its person chose of what waits under `key`, through the connection there is
    /// now, which may have been made again while they thought about it. What could not be done is
    /// asked again: at once where the host was not reached, and else as what waits is next looked at.
    async fn does(
        self: &Arc<Self>,
        session_id: SessionId,
        key: &str,
        choice: &crate::waiting::Choice,
    ) {
        use oath_protocol::client::ClientError;
        let act = choice.act();
        let goes_on = matches!(act, Request::SessionResume(_));
        let (said, reached) = match self.host(None).await {
            Err(error) => (Some(format!("That was not done: {}", error.message)), false),
            Ok(client) => {
                // Answered once the turn is over, which shows itself what becomes of it.
                if goes_on {
                    self.say(session_id, format!("[{}]", choice.done())).await;
                }
                match (client.call(act.clone()).await, act) {
                    (Ok(Response::SettingAnswer(done)), Request::SettingAnswer(asked)) => {
                        let way = oath_protocol::proposal_words::Way::Editor;
                        let came = oath_protocol::proposal_words::came_of(
                            asked.proposal,
                            &done,
                            asked.answer,
                            way,
                        );
                        (Some(came.join(". ")), true)
                    }
                    (Ok(_), _) if goes_on => (None, true),
                    (Ok(_), _) => (Some(choice.done().to_owned()), true),
                    (Err(error), _) => {
                        let reached = matches!(error, ClientError::Server(_));
                        if goes_on && !reached {
                            // Its turn goes on there, as a prompt's does.
                            return;
                        }
                        self.forget_asked(session_id, key);
                        (Some(format!("That was not done: {error}")), reached)
                    }
                }
            }
        };
        if let Some(said) = said {
            self.say(session_id, format!("[{said}]")).await;
        }
        if !reached {
            self.forget_asked(session_id, key);
            if let Ok(client) = self.host(None).await {
                Arc::clone(self).looking_again(client, session_id).await;
            }
        }
    }

    /// What waits under `key` was not put to the session's person, as far as this knows.
    fn forget_asked(&self, session_id: SessionId, key: &str) {
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            session.waits.remove(key);
        }
    }

    /// Put a question of the session's agent to its person as a form, its prompt open meanwhile. One they
    /// put away is asked in the chat, where their next prompt answers it, so that nobody waits at
    /// nothing.
    async fn ask_the_question(self: &Arc<Self>, session_id: SessionId, ask: session::PersonAsk) {
        {
            let mut state = self.state();
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return;
            };
            // Over already, or asked by a form that stands.
            if session.questions_over.contains(&ask.id)
                || session.person_asked.contains_key(&ask.id)
            {
                return;
            }
            session.person_asked.insert(ask.id, None);
        }
        let form = crate::waiting::question_form(&session_id.to_string(), &ask);
        let (request, answer) = self.peer.request("elicitation/create", form).await;
        let is_still = {
            let mut state = self.state();
            (state.sessions.get_mut(&session_id))
                .and_then(|session| session.person_asked.get_mut(&ask.id))
                .map(|asked| *asked = Some(request))
                .is_some()
        };
        if !is_still {
            self.withdraw(request).await;
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let answered = answer.await.ok().and_then(Result::ok);
            // Taken back, or the session was let go of.
            if (me.state().sessions.get_mut(&session_id))
                .is_none_or(|session| session.person_asked.remove(&ask.id).is_none())
            {
                return;
            }
            let question_id = ask.id;
            let request = match crate::waiting::answered(&ask, answered.as_ref()) {
                Answered::With(answer) => Some(Request::QuestionAnswer(
                    oath_protocol::command::QuestionAnswerParams {
                        question_id,
                        answer,
                        attachments: Vec::new(),
                    },
                )),
                Answered::Declined => {
                    let declines = oath_protocol::command::QuestionDeclineParams { question_id };
                    Some(Request::QuestionDecline(declines))
                }
                Answered::InChat => None,
            };
            if let Some(request) = request {
                let sent = match me.host(None).await {
                    Ok(client) => client
                        .call(request)
                        .await
                        .map_err(|error| error.to_string()),
                    Err(error) => Err(error.message),
                };
                let Err(why) = sent else { return };
                me.say(session_id, format!("[Your answer was not taken: {why}]"))
                    .await;
                let mut state = me.state();
                if (state.sessions.get_mut(&session_id))
                    .is_none_or(|session| session.questions_over.contains(&question_id))
                {
                    return;
                }
            }
            me.say(session_id, ask.said()).await;
            if let Some(session) = me.state().sessions.get_mut(&session_id) {
                session.ends_for(&ask);
            }
        });
    }

    /// What the host says of the session the editor's `session_id` works in, read and nothing else.
    async fn snapshot(
        &self,
        client: &Client,
        session_id: SessionId,
    ) -> Result<SessionSnapshot, RpcError> {
        let host = {
            let mut state = self.state();
            let session =
                (state.sessions.get_mut(&session_id)).ok_or_else(|| not_open(session_id))?;
            session.quiet += 1;
            session.host
        };
        let read = client
            .call(Request::SessionAttach(SessionAttachParams {
                session_id: host,
                cursor: None,
            }))
            .await;
        match read {
            Ok(Response::SessionAttach(result)) => Ok(result.snapshot),
            other => {
                if let Some(session) = self.state().sessions.get_mut(&session_id) {
                    session.quiet = session.quiet.saturating_sub(1);
                }
                Err(other.map_or_else(host_error, |_| mismatched("session.attach")))
            }
        }
    }

    /// [`Self::look_again`], by a type of its own: a form's answer is given through a connection that
    /// may be made again, which looks again.
    fn looking_again(
        self: Arc<Self>,
        client: Arc<Client>,
        session_id: SessionId,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move { self.look_again(&client, session_id).await })
    }

    /// [`Self::ask_the_question`], for the same reason.
    fn asking(
        self: Arc<Self>,
        session_id: SessionId,
        ask: session::PersonAsk,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move { self.ask_the_question(session_id, ask).await })
    }

    /// Put to the session's person what came to wait for them as its agent worked.
    async fn look_again(self: &Arc<Self>, client: &Arc<Client>, session_id: SessionId) {
        let steps = |to: fn(Looks) -> Looks| {
            let mut state = self.state();
            let session = state.sessions.get_mut(&session_id)?;
            let was = session.looks;
            session.looks = to(was);
            Some(was)
        };
        let begins = steps(|was| match was {
            Looks::Idle => Looks::Looking,
            Looks::Looking | Looks::Again => Looks::Again,
        });
        if begins != Some(Looks::Idle) {
            return;
        }
        loop {
            if let Ok(snapshot) = self.snapshot(client, session_id).await {
                self.tell_of_servers(session_id, &snapshot.editor_servers)
                    .await;
                // Every call's of a turn that ended, those of another client's among them.
                if let Some(session) = self.state().sessions.get_mut(&session_id) {
                    session.spent.take(&snapshot);
                }
                self.show_usage(session_id).await;
                let forms = self.state().forms;
                let waits = Self::what_waits(client, &snapshot, forms).await;
                self.put_to_them(client, session_id, waits, true).await;
            }
            let ended = steps(|was| match was {
                Looks::Again => Looks::Looking,
                Looks::Idle | Looks::Looking => Looks::Idle,
            });
            if ended != Some(Looks::Again) {
                return;
            }
        }
    }

    /// All that waits in the session `snapshot` is of beside what is asked as a permission, the changes
    /// of its person's settings among it where `proposals`.
    async fn what_waits(client: &Client, snapshot: &SessionSnapshot, proposals: bool) -> Gathered {
        let mut gathered = Gathered::from(crate::waiting::of_snapshot(snapshot));
        // While a turn works its agent may publish or let go of one: it is not said to be settled.
        if snapshot.current_turn_id.is_some() {
            gathered.unknown.push(crate::waiting::CHANGES);
        }
        if proposals {
            let session = snapshot.session.session_id;
            match oath_protocol::proposal_words::waiting(client, session).await {
                Ok(all) => gathered.waits.extend(
                    (all.iter()).map(|(one, shown)| crate::waiting::of_proposal(one, shown)),
                ),
                Err(error) => {
                    tracing::warn!(%error, "the changes of settings that wait could not be read");
                    gathered.unknown.push(crate::waiting::PROPOSAL);
                }
            }
        }
        gathered
    }

    /// `/waiting`: all that waits for the session's person, each with how it is answered.
    async fn show_waiting(
        self: &Arc<Self>,
        session_id: SessionId,
    ) -> Result<PromptResponse, RpcError> {
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        self.usable(session_id)?;
        let snapshot = self.snapshot(&client, session_id).await?;
        let waits = Self::what_waits(&client, &snapshot, true).await;
        self.say(session_id, crate::waiting::all(&snapshot, &waits.waits))
            .await;
        Ok(PromptResponse {
            stop_reason: StopReason::EndTurn,
        })
    }

    /// What a person asks of their session itself, done or said, in the session the editor's works in.
    async fn asked_of_session(
        self: &Arc<Self>,
        ticket: Ticket,
        session_id: SessionId,
        asked: OfSession,
    ) -> Result<PromptResponse, RpcError> {
        use crate::commands::Title;
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        let host = self.usable(session_id)?;
        let cancelled = || {
            Ok(PromptResponse {
                stop_reason: StopReason::Cancelled,
            })
        };
        // Cancelled before anything was done of it: nothing is.
        if self.is_cancelled(ticket) {
            return cancelled();
        }
        let lines = |lines: Vec<String>| translate::fenced(&lines.join("\n"));
        let said = match asked {
            // What came of either is an event's to say.
            OfSession::Pause => {
                let pause = oath_protocol::command::SessionPauseParams { session_id: host };
                client
                    .call(Request::SessionPause(pause))
                    .await
                    .map_err(host_error)?;
                None
            }
            OfSession::Resume => return self.go_on(ticket, session_id, &client, host).await,
            OfSession::Status => {
                let snapshot = self.snapshot(&client, session_id).await?;
                let held = (snapshot.session.held.as_ref()).map(|held| {
                    format!("waiting for you: {}; `/resume` continues", held_words(held))
                });
                let typed = oath_protocol::program_words::Typed::EDITOR;
                let words = oath_protocol::state_words::status(&snapshot, typed, held);
                Some(lines(words))
            }
            OfSession::Usage => {
                let snapshot = self.snapshot(&client, session_id).await?;
                Some(lines(oath_protocol::state_words::usage(&snapshot.usage)))
            }
            OfSession::Context => {
                let inspect = oath_protocol::command::ContextInspectParams {
                    session_id: host,
                    turn_id: None,
                    manifest_id: None,
                };
                Some(match client.call(Request::ContextInspect(inspect)).await {
                    Ok(Response::ContextInspect(found)) => {
                        lines(oath_protocol::state_words::budget(&found))
                    }
                    Ok(_) => return Err(mismatched("context.inspect")),
                    Err(ClientError::Server(why)) if why.code == ProtocolErrorCode::NotFound => {
                        "No model call was made in this session yet.".to_owned()
                    }
                    Err(error) => return Err(host_error(error)),
                })
            }
            OfSession::Title(title) => {
                let called = match title {
                    Title::Asked => self.snapshot(&client, session_id).await?.session.title,
                    Title::Agents => self.call_it(&client, session_id, None).await?,
                    Title::Given(title) => self.call_it(&client, session_id, Some(title)).await?,
                };
                Some(crate::commands::called(called.as_deref()))
            }
            OfSession::Fork => {
                let fork = oath_protocol::command::SessionForkParams { session_id: host };
                let Response::SessionFork(forked) = client
                    .call(Request::SessionFork(fork))
                    .await
                    .map_err(host_error)?
                else {
                    return Err(mismatched("session.fork"));
                };
                Some(crate::commands::forked(&forked.session))
            }
            OfSession::Archive => {
                let archive = oath_protocol::command::SessionArchiveParams { session_id: host };
                client
                    .call(Request::SessionArchive(archive))
                    .await
                    .map_err(host_error)?;
                Some(crate::commands::archived(host))
            }
        };
        if let Some(said) = said {
            self.say(session_id, said).await;
        }
        Ok(PromptResponse {
            stop_reason: StopReason::EndTurn,
        })
    }

    /// `/resume`: have a session that was paused go on, or one whose work its host held for its person. A prompt
    /// that says nothing: it lasts as long as the turn that goes on, and its cancel stops that one and no other.
    async fn go_on(
        self: &Arc<Self>,
        ticket: Ticket,
        session_id: SessionId,
        client: &Arc<Client>,
        host: SessionId,
    ) -> Result<PromptResponse, RpcError> {
        let now = self.snapshot(client, session_id).await?;
        let turn = now.current_turn_id;
        let halted = now.session.status == oath_protocol::dto::SessionState::Paused
            || now.session.held.is_some();
        let (done, ended) = oneshot::channel();
        {
            let mut state = self.state();
            let cancelled =
                (state.arrived.get(&ticket)).is_some_and(|arrived| *arrived.cancelled.borrow());
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return Err(not_open(session_id));
            };
            if cancelled {
                return Ok(PromptResponse {
                    stop_reason: StopReason::Cancelled,
                });
            }
            if session.undoing {
                return Err(RpcError::invalid_params(
                    "an undo is already running in this session",
                ));
            }
            // The host would have it wait for what runs to end, to find nothing then. What waits it looks at
            // again: an answer that came too late leaves a turn that only this has go on.
            let runs = match turn {
                Some(_) => now.turn_waits == Some(false),
                None => session.prompt.is_some(),
            };
            if !halted && runs {
                return Err(RpcError::invalid_params(
                    "this session is not paused: what is at work in it goes on by itself, or once \
                     what it asks you is answered",
                ));
            }
            session.is_to_go_on(Prompt::going_on(ticket, done));
        }
        self.is_known_of(ticket);
        let (me, asks) = (Arc::clone(self), Arc::clone(client));
        tokio::spawn(async move {
            me.have_it_go_on(&asks, (session_id, host, ticket), turn)
                .await;
        });
        let ending = ended
            .await
            .map_err(|_| RpcError::internal("the prompt was abandoned"))?;
        // A turn may have reached a server and listed its prompts.
        self.offer_commands(client, session_id).await;
        ending.map(|stop_reason| PromptResponse { stop_reason })
    }

    /// Ask the host to have its session `host` go on for the prompt `serial`, with `turn` where one waits, and end
    /// that prompt where no turn is left to.
    async fn have_it_go_on(
        &self,
        client: &Client,
        (session_id, host, serial): (SessionId, SessionId, Ticket),
        turn: Option<TurnId>,
    ) {
        self.after_cancelling(session_id).await;
        let asks = (self.state().sessions.get_mut(&session_id))
            .is_some_and(|session| session.asks_to_go_on(serial, turn));
        if !asks {
            self.finish(session_id, serial, Ok(StopReason::Cancelled));
            return;
        }
        let resume = oath_protocol::command::SessionResumeParams {
            session_id: host,
            // The person watches it in their editor, which can cancel it.
            intent: Some(oath_protocol::dto::TurnIntent::Interactive),
        };
        let resumed = client.call(Request::SessionResume(resume)).await;
        // Answered once what went on has ended, or waits again: its frames end the prompt, as they do any. None
        // comes where nothing waited to go on, nor of a turn that waits for an answer, as it did.
        let now = self.snapshot(client, session_id).await;
        self.until_read(session_id).await;
        if let Err(error) = resumed {
            self.finish(session_id, serial, Err(host_error(error)));
            return;
        }
        let waits = now.is_ok_and(|now| {
            now.pending_questions.is_empty()
                && (self.state().sessions.get_mut(&session_id))
                    .is_some_and(|session| session.goes_on_with(serial, now.current_turn_id))
        });
        if !waits {
            self.finish(session_id, serial, Ok(StopReason::EndTurn));
        }
    }

    /// Wait until all that the host sent before it answered the last look at `session_id` is read.
    async fn until_read(&self, session_id: SessionId) {
        let began = std::time::Instant::now();
        while began.elapsed() < TO_CLOSE
            && (self.state().sessions.get(&session_id)).is_some_and(|session| session.quiet > 0)
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// `/servers`: the MCP servers the editor passes the session, listed, let run or stopped, in their
    /// person's own words where no form is shown.
    async fn ask_of_servers(
        self: &Arc<Self>,
        session_id: SessionId,
        asked: crate::waiting::OfServers,
    ) -> Result<PromptResponse, RpcError> {
        use crate::waiting::OfServers;
        use oath_protocol::command::{ExtensionDisableParams, ExtensionEnableParams};
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        self.usable(session_id)?;
        // As they are now: a file one runs may have changed since they were last offered.
        let offered = (self.state().sessions.get(&session_id))
            .and_then(|session| Some((session.host, session.servers.clone()?)));
        let shown = self.snapshot(&client, session_id).await?.editor_servers;
        let servers = match offered {
            Some((host, servers)) => {
                let _ = self.offer(&client, host, servers).await;
                self.snapshot(&client, session_id).await?.editor_servers
            }
            None => shown.clone(),
        };
        let find = |name: &str| {
            (servers.iter().find(|server| server.called == name))
                .and_then(|server| Some((server, server.extension_id?)))
                .ok_or_else(|| {
                    RpcError::invalid_params(format!(
                        "your editor passes no MCP server called `{name}` here: `/servers` lists them"
                    ))
                })
        };
        let said = match asked {
            OfServers::List => translate::fenced(&crate::waiting::servers(&servers)),
            OfServers::Enable(name, reach) => {
                let (server, extension_id) = find(&name)?;
                let was = shown.iter().find(|was| was.called == name);
                if was.is_some_and(|was| was.digest == server.digest) {
                    let enable = Request::ExtensionEnable(ExtensionEnableParams {
                        extension_id,
                        digest: server.digest.clone(),
                        visibility: None,
                        reach: server.url.is_none().then_some(reach),
                    });
                    client.call(enable).await.map_err(host_error)?;
                    format!("[`{name}` takes part from your agent's next turn.]")
                } else {
                    // What they said yes to is not what it is now.
                    format!(
                        "[`{name}` changed since you were shown it, and is not let run. As it is now, for \
                         you to say so again:]\n{}",
                        translate::fenced(&crate::waiting::servers(std::slice::from_ref(server)))
                    )
                }
            }
            OfServers::Disable(name) => {
                let (_, extension_id) = find(&name)?;
                let disable = Request::ExtensionDisable(ExtensionDisableParams { extension_id });
                client.call(disable).await.map_err(host_error)?;
                format!("[`{name}` is stopped, and takes no part.]")
            }
        };
        self.say(session_id, said).await;
        // Its form is taken back, where one stands.
        self.look_again(&client, session_id).await;
        Ok(PromptResponse {
            stop_reason: StopReason::EndTurn,
        })
    }

    /// A patch's diff, as the editor shows a change; nothing for an
    /// artifact that is not one.
    async fn diff(
        &self,
        client: &Client,
        artifact: ArtifactId,
        cwd: &Path,
        creates: bool,
    ) -> (Vec<ToolCallContent>, Vec<crate::wire::ToolCallLocation>) {
        let none = (Vec::new(), Vec::new());
        let Ok(Response::ArtifactGet(got)) = client
            .call(Request::ArtifactGet(ArtifactGetParams {
                artifact_id: artifact,
                line_range: None,
                byte_range: None,
            }))
            .await
        else {
            return none;
        };
        if got.artifact.mime_type != "text/x-diff" {
            return none;
        }
        match read_text(client, artifact, MAX_DIFF_BYTES).await {
            Some((text, false)) => (
                translate::diffs(&text, cwd, creates),
                translate::changed_lines(&text, cwd),
            ),
            Some((_, true)) => (
                vec![ToolCallContent::text(format!(
                    "The change is too large to show here; it is artifact {artifact}."
                ))],
                Vec::new(),
            ),
            None => none,
        }
    }

    // ---- questions ------------------------------------------------------------------

    /// Put a session's waiting questions to the editor that are not yet.
    async fn present_waiting(self: &Arc<Self>, client: &Arc<Client>, session_id: SessionId) {
        let places = (self.state().sessions.get(&session_id))
            .map(Session::childrens_places)
            .unwrap_or_default();
        for place in std::iter::once(Place::from(session_id)).chain(places) {
            let questions = (self.state().at(place))
                .map(Session::unpresented)
                .unwrap_or_default();
            for question in questions {
                self.present(client, place, question).await;
            }
            let sign_ins = (self.state().at(place))
                .map(Session::unpresented_sign_ins)
                .unwrap_or_default();
            for ask in sign_ins {
                self.present_sign_in(client, place, ask).await;
            }
        }
    }

    /// Show the session's person what `one` is of, in a tool call of its own, before they are asked: an
    /// instruction file as the host read it, a tool as it was and is, a worker's changes. `one` is then of
    /// what was shown, at its digest. One that cannot be shown, or was settled meanwhile, is not asked
    /// about: it is said where to look at it.
    async fn show_first(
        &self,
        client: &Client,
        session_id: SessionId,
        one: Waits,
    ) -> Option<Waits> {
        let Some(shows) = one.shows.clone() else {
            return Some(one);
        };
        let Shown {
            id,
            title,
            asked,
            status,
            content,
        } = match shows {
            Shows::File(ask) => Self::file_shown(client, ask).await,
            Shows::Tool(held) => Self::tool_shown(client, held).await,
            Shows::Changes(of) => {
                let cwd = (self.state().sessions.get(&session_id)).map(|s| s.cwd.clone());
                self.changes_shown(client, of, &cwd.unwrap_or_default(), &one)
                    .await
            }
        };
        let call = session::shown_call(&id, title);
        self.update(session_id, call).await;
        let update = ToolCallUpdate {
            tool_call_id: id,
            status: Some(status),
            content: Some(content),
            ..ToolCallUpdate::default()
        };
        self.update(session_id, SessionUpdate::ToolCallUpdate(update))
            .await;
        asked.map(|asked| Waits {
            key: one.key,
            ..asked
        })
    }

    async fn file_shown(client: &Client, ask: session::InstructionAsk) -> Shown {
        let shows = oath_protocol::command::InstructionsShowParams {
            root: ask.folder.clone(),
            path: ask.path.clone(),
        };
        let (id, title) = (
            ask.tool_call_id(),
            format!("{} changed by an agent", ask.shown_path()),
        );
        let shown = match client.call(Request::InstructionsShow(shows)).await {
            Ok(Response::InstructionsShow(shown)) => Ok(*shown),
            Ok(_) => Err("the host answered something else".to_owned()),
            Err(error) => Err(error.to_string()),
        };
        let (asked, status, content) = match session::instruction_offer(ask, shown) {
            session::InstructionOffer::Ask(ask, review) => (
                Some(crate::waiting::of_instructions(&ask)),
                ToolCallStatus::Completed,
                review,
            ),
            session::InstructionOffer::Settled(status, text) => {
                (None, status, vec![ToolCallContent::text(text)])
            }
        };
        Shown {
            id,
            title,
            asked,
            status,
            content,
        }
    }

    async fn tool_shown(client: &Client, held: oath_protocol::dto::HeldBackTool) -> Shown {
        use oath_core::text::{difference_lines, named_code_points, reveal, reveal_keeping_lines};
        let id = format!("tool-{}", held.digest);
        let title = format!(
            "`{}`'s tool `{}`, as it is now",
            reveal(&held.integration),
            reveal(&held.tool)
        );
        let list = Request::ExtensionList(oath_protocol::command::ExtensionListParams {});
        let tool = match client.call(list).await {
            Ok(Response::ExtensionList(listed)) => (listed.extensions.into_iter())
                .find(|entry| entry.extension_id == held.integration_id)
                .and_then(|entry| {
                    let mut tools = entry.tools.into_iter();
                    tools.find(|tool| tool.remote_name == held.tool)
                }),
            _ => None,
        };
        let shown = tool
            .and_then(|tool| Some((tool.held_back?, tool.definition_digest?, tool.description)));
        let Some((definition, digest, description)) = shown else {
            return Shown {
                id,
                title,
                asked: None,
                status: ToolCallStatus::Failed,
                content: vec![ToolCallContent::text(format!(
                    "What it says of itself could not be read. {}",
                    crate::waiting::of_tool(&held).how
                ))],
            };
        };
        let whole = |description: &str, schema: &Value| {
            let schema = serde_json::to_string_pretty(schema).unwrap_or_default();
            reveal_keeping_lines(&format!("{description}\n\n{schema}")).into_owned()
        };
        let now = whole(&description, &definition.input_schema);
        let mut content = Vec::new();
        if !definition.invisible.is_empty() {
            content.push(ToolCallContent::text(format!(
                "It holds characters you cannot see: {}. Each is shown as its escape, and none \
                 reaches a model.",
                named_code_points(&definition.invisible)
            )));
        }
        content.push(ToolCallContent::text(
            "What it says of itself, and what it takes:",
        ));
        content.push(ToolCallContent::text(translate::fenced(&now)));
        match &definition.accepted {
            Some(accepted) => {
                let before = whole(&accepted.description, &accepted.input_schema);
                content.push(ToolCallContent::text(if before == now {
                    "What changed is past what a model is shown of it: cut from its description, or an \
                     example or a comment in what it takes."
                        .to_owned()
                } else {
                    "Its difference from what you accepted (- removed, + added):".to_owned()
                }));
                if before != now {
                    let lines = difference_lines(&before, &now).join("\n");
                    content.push(ToolCallContent::text(translate::fenced(&lines)));
                }
            }
            None => content.push(ToolCallContent::text(
                "Its server listed it after you accepted its tools.",
            )),
        }
        Shown {
            id,
            title,
            asked: Some(crate::waiting::of_tool(&oath_protocol::dto::HeldBackTool {
                digest,
                ..held
            })),
            status: ToolCallStatus::Completed,
            content,
        }
    }

    /// `one`'s changes, file by file. They are asked about whether or not they can be shown: nothing of
    /// them is another by the time they are answered.
    async fn changes_shown(
        &self,
        client: &Client,
        of: oath_protocol::command::ChangesetInspectParams,
        cwd: &Path,
        one: &Waits,
    ) -> Shown {
        let id = format!("changes-{}", of.changeset_id);
        let command = format!("oath changeset show {} {}", of.session_id, of.changeset_id);
        let content = match client.call(Request::ChangesetInspect(of)).await {
            Ok(Response::ChangesetInspect(shown)) => {
                self.diff(client, shown.diff_artifact_id, cwd, false)
                    .await
                    .0
            }
            _ => Vec::new(),
        };
        let (status, content) = if content.is_empty() {
            let text = format!("They could not be shown here: `{command}` shows them.");
            (ToolCallStatus::Failed, vec![ToolCallContent::text(text)])
        } else {
            (ToolCallStatus::Completed, content)
        };
        Shown {
            id,
            title: "What a worker changed".to_owned(),
            asked: Some(one.clone()),
            status,
            content,
        }
    }

    /// Ask the editor whether to start a waiting call's sign-in or decline
    /// it, as it is asked an approval. Starting it gives the editor the address
    /// to open and what consent shows; the adapter, like the host, opens
    /// nothing.
    async fn present_sign_in(
        self: &Arc<Self>,
        client: &Arc<Client>,
        place: Place,
        mut ask: session::SignInAsk,
    ) {
        // A wait learned from its frame names the integration by its
        // extension alone; the person is asked by the name they configured
        // it under, read from the host's listing, and the name
        // is kept for a later presentation.
        if ask.integration.is_none()
            && let Ok(Response::ExtensionList(listed)) = client
                .call(Request::ExtensionList(
                    oath_protocol::command::ExtensionListParams {},
                ))
                .await
        {
            ask.integration = listed
                .extensions
                .into_iter()
                .find(|entry| entry.extension_id == ask.integration_id)
                .map(|entry| entry.name);
            let mut state = self.state();
            if let Some(asked) = state
                .at(place)
                .and_then(|session| session.sign_ins.get_mut(&ask.integration_id))
                && asked.ask.integration.is_none()
            {
                asked.ask.integration.clone_from(&ask.integration);
            }
        }
        self.update(place, session::sign_in_call(&ask)).await;
        let (request, answer) = self
            .peer
            .request(
                "session/request_permission",
                to_value(&RequestPermission {
                    session_id: place.to_string(),
                    tool_call: PermissionToolCall {
                        tool_call_id: ask.tool_call_id(),
                        title: format!("Sign in to {}?", ask.name()),
                        status: ToolCallStatus::Pending,
                        content: vec![ToolCallContent::text(ask.text())],
                        kind: None,
                        locations: Vec::new(),
                        raw_input: None,
                    },
                    options: translate::sign_in_options(),
                }),
            )
            .await;
        let still_asked = {
            let mut state = self.state();
            state
                .at(place)
                .and_then(|session| session.sign_ins.get_mut(&ask.integration_id))
                .map(|asked| asked.request = Some(request))
                .is_some()
        };
        if !still_asked {
            self.withdraw(request).await;
            return;
        }
        let me = Arc::clone(self);
        let client = Arc::clone(client);
        tokio::spawn(async move {
            let answered = answer.await.ok().and_then(Result::ok);
            me.signed_in_or_declined(&client, place, ask, answered)
                .await;
        });
    }

    /// The editor chose to start a sign-in or decline it, or neither: one
    /// it cancelled is left waiting for the person elsewhere.
    async fn signed_in_or_declined(
        self: &Arc<Self>,
        client: &Client,
        place: Place,
        ask: session::SignInAsk,
        answer: Option<Value>,
    ) {
        if let Some(session) = self.state().at(place)
            && let Some(asked) = session.sign_ins.get_mut(&ask.integration_id)
        {
            asked.request = None;
        }
        let Some(crate::wire::PermissionOutcome::Selected { option_id }) = answer
            .and_then(|value| serde_json::from_value::<PermissionResponse>(value).ok())
            .map(|response| response.outcome)
        else {
            return;
        };
        let content = match translate::sign_in_answer(&option_id) {
            Some(translate::SignInAnswer::SignIn) => match client
                .call(Request::IntegrationSignIn(
                    oath_protocol::command::IntegrationSignInParams {
                        integration_id: ask.integration_id,
                    },
                ))
                .await
            {
                Ok(Response::IntegrationSignIn(started)) => {
                    let mut content: Vec<ToolCallContent> = started
                        .consent
                        .iter()
                        .map(|line| ToolCallContent::text(line.clone()))
                        .collect();
                    let page = self
                        .open_a_page(place, &started.address, &started.consent.join("\n"))
                        .await;
                    if let Some(session) = self.state().at(place)
                        && let Some(asked) = session.sign_ins.get_mut(&ask.integration_id)
                    {
                        asked.page = page;
                    }
                    content.push(ToolCallContent::text(
                        "Open this address in your browser to sign in; the call goes on once \
                         you have.",
                    ));
                    content.push(ToolCallContent::Content {
                        content: ContentBlock::ResourceLink {
                            uri: started.address,
                            name: format!("Sign in to {}", started.integration),
                            mime_type: None,
                        },
                    });
                    (ToolCallStatus::InProgress, content)
                }
                Ok(_) => return,
                Err(error) => (
                    ToolCallStatus::Failed,
                    vec![ToolCallContent::text(format!(
                        "The sign-in could not start: {error}"
                    ))],
                ),
            },
            Some(translate::SignInAnswer::Decline) => match client
                .call(Request::IntegrationSignInDecline(
                    oath_protocol::command::IntegrationSignInDeclineParams {
                        integration_id: ask.integration_id,
                        session_id: Some(self.host_of(place.session)),
                    },
                ))
                .await
            {
                Ok(_) => (
                    ToolCallStatus::Failed,
                    vec![ToolCallContent::text(
                        "Declined: the call is not sent, and the agent is told.",
                    )],
                ),
                Err(error) => (
                    ToolCallStatus::Failed,
                    vec![ToolCallContent::text(format!(
                        "The decline was not taken: {error}"
                    ))],
                ),
            },
            None => {
                tracing::warn!(%option_id, "the editor chose an answer it was not offered");
                return;
            }
        };
        self.update(
            place,
            SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                tool_call_id: ask.tool_call_id(),
                status: Some(content.0),
                content: Some(content.1),
                ..ToolCallUpdate::default()
            }),
        )
        .await;
    }

    /// Put a question to the editor, offering once, for the task or no, and say
    /// so to the host.
    async fn present(self: &Arc<Self>, client: &Arc<Client>, place: Place, question: Question) {
        let shown = {
            let mut state = self.state();
            let Some(session) = state.at(place) else {
                return;
            };
            question
                .operation_id
                .is_some_and(|operation| session.shown(operation))
        };
        if !shown {
            self.update(place, session::question_call(&question)).await;
        }
        // Everything its call does, as the host has it now.
        let inspects = Request::ApprovalInspect(oath_protocol::command::ApprovalInspectParams {
            approval_id: question.approval_id,
        });
        let inspected = match client.call(inspects).await {
            Ok(Response::ApprovalInspect(inspected)) => Some(*inspected),
            _ => None,
        };
        let (cwd, call) = {
            let mut state = self.state();
            let session = state.at(place);
            let found = session.map(|s| {
                let call = question
                    .operation_id
                    .and_then(|operation| s.call(operation));
                (s.cwd.clone(), call.cloned())
            });
            found.unwrap_or_default()
        };
        let mut content = vec![ToolCallContent::text(question.text())];
        match &inspected {
            Some(inspected) => content.extend(translate::does(inspected, &cwd)),
            None => content.push(ToolCallContent::text(format!(
                "What it would do could not be read here; `oath approval show {}` shows it.",
                question.approval_id
            ))),
        }
        let options = translate::options(&question.capability, question.tainted, &question.reach);
        let raw_input = (inspected.as_ref())
            .and_then(|inspected| serde_json::from_str(&inspected.sends.as_ref()?.text).ok())
            .map(translate::revealed);
        // Where the change is, which a link leads to or an agent's own copy of the folder holds.
        let locations = match inspected
            .as_ref()
            .and_then(|inspected| inspected.change.as_ref())
        {
            Some(change) => {
                let at = change.copy.as_deref().map_or(cwd.as_path(), Path::new);
                (std::iter::once(&change.path).chain(&change.moved_to))
                    .map(|path| crate::wire::ToolCallLocation {
                        path: translate::absolute(at, path),
                        line: None,
                    })
                    .collect()
            }
            None => (call.as_ref()).map_or_else(Vec::new, |call| call.locations.clone()),
        };
        let (request, answer) = self
            .peer
            .request(
                "session/request_permission",
                to_value(&RequestPermission {
                    session_id: place.to_string(),
                    tool_call: PermissionToolCall {
                        tool_call_id: question.tool_call_id(),
                        // The call's own, which this is about; the question is in its content.
                        title: call.as_ref().map_or_else(
                            || format!("{} on {}", question.capability, question.resource),
                            |call| call.title.clone(),
                        ),
                        kind: call.as_ref().map(|call| call.kind),
                        status: ToolCallStatus::Pending,
                        content,
                        locations,
                        raw_input,
                    },
                    options,
                }),
            )
            .await;
        let still_asked = {
            let mut state = self.state();
            state
                .at(place)
                .and_then(|session| session.asked.get_mut(&question.approval_id))
                .map(|asked| asked.request = Some(request))
                .is_some()
        };
        if !still_asked {
            // It ended while it was being put: take it back at once.
            self.withdraw(request).await;
            return;
        }
        if let Err(error) = client
            .call(Request::ApprovalPresent(ApprovalPresentParams {
                approval_id: question.approval_id,
            }))
            .await
        {
            tracing::debug!(%error, "the host did not record the question as presented");
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let answered = answer.await.ok().and_then(Result::ok);
            me.answered(place, question.approval_id, answered).await;
        });
    }

    /// The editor answered a question, or did not: one it cancelled is left
    /// waiting for an answer elsewhere.
    ///
    /// Boxed, since giving the answer may connect again, and connecting
    /// again puts waiting questions to the editor, whose answers come here.
    fn answered(
        self: Arc<Self>,
        place: Place,
        approval_id: ApprovalRequestId,
        answer: Option<Value>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let question = self
                .state()
                .at(place)
                .and_then(|session| session.asked.get_mut(&approval_id))
                .map(|asked| {
                    asked.request = None;
                    asked.question.clone()
                });
            let Some(question) = question else {
                return;
            };
            let Some(crate::wire::PermissionOutcome::Selected { option_id }) = answer
                .and_then(|value| serde_json::from_value::<PermissionResponse>(value).ok())
                .map(|response| response.outcome)
            else {
                return;
            };
            // Through the connection there is now, which may have been made
            // again while the person thought about it.
            let client = match self.host(None).await {
                Ok(client) => client,
                Err(error) => {
                    tracing::warn!(%approval_id, error = %error.message, "the editor's answer could not be given");
                    return;
                }
            };
            let Some(answer) = translate::answer(
                &option_id,
                &question.capability,
                question.tainted,
                &question.reach,
            ) else {
                tracing::warn!(%option_id, "the editor chose an answer it was not offered");
                self.ask_again(&client, place, approval_id).await;
                return;
            };
            if let Err(error) = client
                .call(Request::ApprovalResolve(ApprovalResolveParams {
                    approval_id,
                    answer,
                }))
                .await
            {
                tracing::warn!(%approval_id, %error, "the host did not take the editor's answer");
                self.ask_again(&client, place, approval_id).await;
            }
        })
    }

    /// Put a question the editor's answer did not settle to it again, so
    /// a refused or unoffered answer never leaves the question waiting with
    /// no prompt. One the host has since settled is gone from the session by
    /// its event, and is not put again; one settled meanwhile is withdrawn when
    /// its event arrives, as any is.
    async fn ask_again(
        self: &Arc<Self>,
        client: &Arc<Client>,
        place: Place,
        approval_id: ApprovalRequestId,
    ) {
        let still_waiting = self
            .state()
            .at(place)
            .and_then(|session| session.asked.get_mut(&approval_id))
            .map(|asked| {
                if asked.request.is_none() {
                    asked.presenting = false;
                }
            })
            .is_some();
        if still_waiting {
            self.present_waiting(client, place.session).await;
        }
    }

    /// Ask the editor `method`, for the prompt `ticket`: its answer, none where it gave an error or
    /// the prompt was cancelled first, the question then taken back.
    async fn asked_until_cancelled(
        &self,
        ticket: Ticket,
        method: &str,
        params: Value,
    ) -> Option<Value> {
        let (request, answer) = self.peer.request(method, params).await;
        tokio::select! {
            answer = answer => answer.ok().and_then(Result::ok),
            () = self.until_cancelled(ticket) => {
                self.withdraw(request).await;
                None
            }
        }
    }

    async fn withdraw(&self, request: i64) {
        self.peer
            .notify("$/cancel_request", json!({ "requestId": request }))
            .await;
    }

    // ---- undo -----------------------------------------------------------------------

    /// The host session the editor's `session_id` works in: itself, unless
    /// a restore continued its conversation elsewhere.
    fn host_of(&self, session_id: SessionId) -> SessionId {
        self.state()
            .sessions
            .get(&session_id)
            .map_or(session_id, |session| session.host)
    }

    /// The host session a request for the editor's `session_id` is sent
    /// for, or the refusal naming the continuation that was deleted, which
    /// sends nothing.
    pub(crate) fn usable(&self, session_id: SessionId) -> Result<SessionId, RpcError> {
        match self.continuation_deleted(session_id) {
            Some(refused) => Err(refused),
            None => Ok(self.host_of(session_id)),
        }
    }

    /// The refusal of every request for the editor's `session_id` once the
    /// session its conversation continued in, or one on the way to it, was
    /// deleted.
    fn continuation_deleted(&self, session_id: SessionId) -> Option<RpcError> {
        self.state()
            .sessions
            .get(&session_id)
            .and_then(|session| session.continuation_deleted)
            .map(|deleted| deleted_continuation(session_id, deleted))
    }

    /// Follow the host's `continued_in` for the editor's `session_id`, as the
    /// host's listing says it now: when it names another session than the one
    /// worked in, what is held here of that one is let go of, its requests to
    /// the editor withdrawn and a prompt in flight ended, and the session named
    /// is attached, the editor's servers offered to it; the session and its
    /// snapshot are answered. A continuation that was deleted is kept, for
    /// [`Self::usable`] to refuse.
    async fn continuation(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
    ) -> Result<Option<(SessionId, SessionSnapshot)>, RpcError> {
        let listed = listing(client, session_id).await?;
        let continues = listed.continued_in.unwrap_or(session_id);
        let (left, withdrawn, cwd, still_held) = {
            let mut state = self.state();
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return Err(not_open(session_id));
            };
            session.continuation_deleted = listed.continuation_deleted;
            if listed.continuation_deleted.is_some() || session.host == continues {
                return Ok(None);
            }
            let left = session.host;
            session.finish_all(&Err(RpcError::invalid_params(format!(
                "a restore continued this session's conversation in session {continues}; prompt \
                 again"
            ))));
            let withdrawn = session.requests();
            *session = session.following(continues);
            let cwd = session.cwd.clone();
            let still_held = state.sessions.values().any(|other| other.host == left);
            (left, withdrawn, cwd, still_held)
        };
        for request in withdrawn {
            self.withdraw(request).await;
        }
        if !still_held {
            let _ = client
                .call(Request::SessionDetach(SessionDetachParams {
                    session_id: left,
                }))
                .await;
        }
        let snapshot = self.attach(client, session_id, cwd, None, false).await?;
        let servers = self
            .state()
            .sessions
            .get(&session_id)
            .and_then(|session| session.servers.clone());
        if let Some(servers) = servers {
            // What waits of them is looked at as the conversation goes on there.
            let (notices, _) = self.offer(client, continues, servers).await;
            for notice in notices {
                self.tell(session_id, notice).await;
            }
        }
        // What was set of that one, and what it is called, may be another by now.
        self.show_settings(client, session_id).await;
        Ok(Some((continues, snapshot)))
    }

    /// [`Self::continuation`], telling the person when the conversation
    /// moved.
    pub(crate) async fn refollow(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
    ) -> Result<(), RpcError> {
        if let Some((continues, _)) = self.continuation(client, session_id).await? {
            self.tell(session_id, continued(continues)).await;
        }
        Ok(())
    }

    /// `/undo` or `/redo` typed in the editor: the host's plan put to the
    /// editor as a permission request, made at its digest when the person
    /// chooses "Restore" and not otherwise, and the restore shown as a tool
    /// call with each restored text file's difference; the editor's session
    /// then works in the session the conversation continues in. The prompt ends
    /// when the command does.
    async fn undo(
        self: &Arc<Self>,
        ticket: Ticket,
        session_id: SessionId,
        command: crate::undo::Command,
    ) -> Result<PromptResponse, RpcError> {
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        let host = self.usable(session_id)?;
        {
            let mut state = self.state();
            let Some(session) = state.sessions.get_mut(&session_id) else {
                return Err(not_open(session_id));
            };
            if session.prompt.is_some() || session.undoing {
                return Err(RpcError::invalid_params(
                    "a prompt or an undo is already running in this session",
                ));
            }
            session.undoing = true;
        }
        self.is_known_of(ticket);
        let asked = self
            .undo_in(&client, ticket, session_id, host, command)
            .await;
        if let Some(session) = self.state().sessions.get_mut(&session_id) {
            session.undoing = false;
        }
        let made = asked?;
        if made {
            // Where the conversation continues now: the tool call said so.
            self.continuation(&client, session_id).await?;
        }
        Ok(PromptResponse {
            stop_reason: StopReason::EndTurn,
        })
    }

    /// The page the session's agents' browser is watched on, opened in the
    /// person's own browser, and served until another is asked for or the editor
    /// is gone.
    async fn show_browser(
        self: &Arc<Self>,
        session_id: SessionId,
    ) -> Result<PromptResponse, RpcError> {
        self.held(session_id)?;
        let client = self.host(None).await?;
        let (over, until) = tokio::sync::watch::channel(false);
        let hosts = oath_watching::Hosts::new(client, Some(session_id));
        let by_a_code = {
            let state = self.state();
            state.opens_pages && state.forms
        };
        if by_a_code {
            let (place, keeper) = oath_watching::show_with_a_code(Arc::new(hosts), until)
                .await
                .map_err(|error| RpcError::internal(format!("it could not be shown: {error}")))?;
            *self
                .watched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(over);
            self.keep_the_door(session_id, &place, keeper).await;
            return Ok(PromptResponse {
                stop_reason: StopReason::EndTurn,
            });
        }
        let shown = oath_watching::show(Arc::new(hosts), true, until)
            .await
            .map_err(|error| RpcError::internal(format!("it could not be shown: {error}")))?;
        *self
            .watched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(over);
        let says = if shown.opened {
            "Your agent's browser is shown in yours. If it did not open, open this address, once"
        } else {
            "Open this address, once, to see your agent's browser"
        };
        self.update(
            session_id,
            SessionUpdate::AgentMessageChunk {
                content: ContentBlock::text(format!("{says}: {}", shown.address)),
                message_id: None,
            },
        )
        .await;
        Ok(PromptResponse {
            stop_reason: StopReason::EndTurn,
        })
    }

    /// Have the editor open the page at `place`, whose address lets nobody in, and let in whoever its person
    /// says is theirs, by the code that page shows: the editor asks them, and answers for nobody.
    async fn keep_the_door(
        self: &Arc<Self>,
        session_id: SessionId,
        place: &str,
        mut keeper: oath_watching::Doorkeeper,
    ) {
        let message = "Your agent's browser, live. The page shows a code: you are asked here whether it \
                       is yours, and it shows nothing before you say so.";
        // Another page of this one's is over, and so is what was asked of it.
        let stands: Vec<i64> = (self.state().sessions.values_mut())
            .filter_map(|session| session.door.take())
            .collect();
        for request in stands {
            self.withdraw(request).await;
        }
        let page = self.open_a_page(session_id, place, message).await;
        // Where the editor does not open it, they do: it lets nobody in by itself.
        self.say(
            session_id,
            format!("Your agent's browser is at {place}, if your editor does not open it."),
        )
        .await;
        let me = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(code) = keeper.next().await {
                let form = json!({
                    "sessionId": session_id,
                    "mode": "form",
                    "message": format!(
                        "A page was opened to watch your agent's browser, and shows the code {code}. \
                         Does yours?"
                    ),
                    "requestedSchema": {
                        "type": "object",
                        "properties": { "answer": { "type": "string", "title": "Your answer",
                            "oneOf": [
                                { "const": "mine", "title": "Yes, mine shows it" },
                                { "const": "not_mine", "title": "No" }
                            ] } },
                        "required": ["answer"]
                    }
                });
                let (request, answer) = me.peer.request("elicitation/create", form).await;
                match me.state().sessions.get_mut(&session_id) {
                    Some(session) => session.door = Some(request),
                    // Closed meanwhile: nobody is asked, and the page is let go of with this.
                    None => {
                        keeper.refuse(&code);
                        return;
                    }
                }
                let said = answer.await.ok().and_then(Result::ok).unwrap_or_default();
                if let Some(session) = me.state().sessions.get_mut(&session_id) {
                    session.door.take_if(|door| *door == request);
                }
                if said["action"] == "accept" && said["content"]["answer"] == "mine" {
                    keeper.let_in(&code);
                    if let Some(page) = &page {
                        me.page_is_over(page).await;
                    }
                    return;
                }
                // Not theirs, or put away: it says so, and is asked about again if it is opened again.
                keeper.refuse(&code);
            }
        });
    }

    /// `/proposals`: the changes of its person's settings that were proposed, listed, shown,
    /// answered or undone, and what came of it said as the agent says a thing.
    async fn ask_of_proposals(
        self: &Arc<Self>,
        session_id: SessionId,
        rest: &str,
    ) -> Result<PromptResponse, RpcError> {
        use oath_protocol::proposal_words::{Way, carry_out, read};
        let asked = read(rest).map_err(RpcError::invalid_params)?;
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        let host = self.usable(session_id)?;
        let printed = self.state().proposals.clone();
        let lines = carry_out(&client, Some(host), asked, &printed, Way::Editor).await;
        self.update(
            session_id,
            SessionUpdate::AgentMessageChunk {
                // In a fence, so that nothing an agent wrote in one is drawn or hidden as Markdown.
                content: ContentBlock::text(translate::fenced(&lines.join("\n"))),
                message_id: None,
            },
        )
        .await;
        Ok(PromptResponse {
            stop_reason: StopReason::EndTurn,
        })
    }

    /// What the person tells an agent program at work with `/tell`, or asks of
    /// one with `/programs`: the one they name, or the only one there is. The
    /// prompt ends once the host has it; what comes of it is shown as the
    /// program's.
    async fn ask_of_programs(
        self: &Arc<Self>,
        session_id: SessionId,
        name: &str,
        rest: &str,
    ) -> Result<PromptResponse, RpcError> {
        use oath_protocol::command::{
            ProgramTaskCancelParams, ProgramTaskResumeParams, ProgramTaskTellParams,
        };
        use oath_protocol::program_words::{OfPrograms, of_programs, spoken_to};
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        self.usable(session_id)?;
        let (programs, at) = self
            .state()
            .sessions
            .get(&session_id)
            .map(|session| (session.programs(), session.programs_at()))
            .unwrap_or_default();
        let request = if name == "/tell" {
            let (program_task_id, words) =
                spoken_to(&programs, rest, name).map_err(RpcError::invalid_params)?;
            Request::ProgramTaskTell(ProgramTaskTellParams {
                program_task_id,
                words,
            })
        } else {
            match of_programs(&programs, rest, name).map_err(RpcError::invalid_params)? {
                OfPrograms::Resume(program_task_id, with) => {
                    Request::ProgramTaskResume(ProgramTaskResumeParams {
                        program_task_id,
                        with: *with,
                    })
                }
                OfPrograms::Cancel(program_task_id) => {
                    Request::ProgramTaskCancel(ProgramTaskCancelParams { program_task_id })
                }
                OfPrograms::List => {
                    self.update(
                        session_id,
                        SessionUpdate::AgentMessageChunk {
                            content: ContentBlock::text(at),
                            message_id: None,
                        },
                    )
                    .await;
                    return Ok(PromptResponse {
                        stop_reason: StopReason::EndTurn,
                    });
                }
            }
        };
        let method = request.method().as_str();
        match client.call(request).await {
            Ok(
                Response::ProgramTaskTell(_)
                | Response::ProgramTaskResume(_)
                | Response::ProgramTaskCancel(_),
            ) => Ok(PromptResponse {
                stop_reason: StopReason::EndTurn,
            }),
            Ok(_) => Err(mismatched(method)),
            Err(error) => Err(host_error(error)),
        }
    }

    /// The plan asked of `host`, put to the editor, and made only at its
    /// digest when "Restore" is chosen; whether a restore was made.
    async fn undo_in(
        self: &Arc<Self>,
        client: &Arc<Client>,
        ticket: Ticket,
        session_id: SessionId,
        host: SessionId,
        command: crate::undo::Command,
    ) -> Result<bool, RpcError> {
        use crate::undo::Command;
        let listed = listing(client, host).await?;
        let unnamed = |name: &str| {
            RpcError::invalid_params(format!(
                "no turn of this session is named {}: name one by its position (#12) or its \
                 identity",
                oath_core::text::reveal(name)
            ))
        };
        let target = match command {
            Command::Undo(None) => listed
                .latest_turn()
                .map(|turn| UndoTarget::Turn(turn.turn_id))
                .ok_or_else(|| RpcError::invalid_params("this session has no turn to undo"))?,
            Command::Undo(Some(name)) => listed
                .turn_named(&name)
                .map(UndoTarget::Turn)
                .ok_or_else(|| unnamed(&name))?,
            Command::Before(name) => listed
                .turn_named(&name)
                .map(UndoTarget::Before)
                .ok_or_else(|| unnamed(&name))?,
            Command::Redo => listed
                .latest_undo(host)
                .map(UndoTarget::Restore)
                .ok_or_else(|| {
                    RpcError::invalid_params(
                        "there is no undo to redo whose conversation continues in this session",
                    )
                })?,
        };
        let mut params = SessionUndoParams {
            session_id: host,
            target,
            overwrite: Vec::new(),
            include: Vec::new(),
            leave: Vec::new(),
            diff: true,
            plan: None,
        };
        // A turn that just ended has its span's close still to come, right
        // after its ending. The host waits for it before it answers; a refusal
        // that may still be that is asked again, within the host's own bound.
        let plan = loop {
            match client.call(Request::SessionUndo(params.clone())).await {
                Ok(Response::SessionUndo(SessionUndoResult::Plan(plan))) => break *plan,
                Ok(_) => return Err(mismatched("session.undo")),
                Err(ClientError::Server(error))
                    if error.code == ProtocolErrorCode::Conflict
                        && self
                            .state()
                            .sessions
                            .get(&session_id)
                            .is_some_and(|session| {
                                session.turn_ended_within(oath_core::restore::SPAN_CLOSE_WAIT)
                            }) =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => return Err(host_error(error)),
            }
        };
        let cwd = self
            .state()
            .sessions
            .get(&session_id)
            .map(|session| session.cwd.clone())
            .unwrap_or_default();
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let tool_call_id = format!(
            "undo-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let title = crate::undo::title(&plan.target);
        self.update(
            session_id,
            SessionUpdate::ToolCall(ToolCall {
                tool_call_id: tool_call_id.clone(),
                title: title.trim_end_matches('?').to_owned(),
                kind: ToolKind::Edit,
                status: ToolCallStatus::Pending,
                ..ToolCall::default()
            }),
        )
        .await;
        let request = to_value(&RequestPermission {
            session_id: session_id.to_string(),
            tool_call: PermissionToolCall {
                tool_call_id: tool_call_id.clone(),
                title,
                status: ToolCallStatus::Pending,
                content: crate::undo::plan_content(&plan, &cwd),
                kind: None,
                locations: Vec::new(),
                raw_input: None,
            },
            options: crate::undo::options(),
        });
        // "Restore" alone makes it; "Cancel", a cancelled request, a cancelled
        // prompt and an option not offered restore nothing.
        let chosen = self
            .asked_until_cancelled(ticket, "session/request_permission", request)
            .await
            .and_then(|value| serde_json::from_value::<PermissionResponse>(value).ok())
            .and_then(|response| match response.outcome {
                crate::wire::PermissionOutcome::Selected { option_id } => Some(option_id),
                _ => None,
            });
        if !chosen.as_deref().is_some_and(crate::undo::makes) {
            self.update(
                session_id,
                SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                    tool_call_id,
                    status: Some(ToolCallStatus::Failed),
                    content: Some(vec![ToolCallContent::text("Nothing was restored.")]),
                    ..ToolCallUpdate::default()
                }),
            )
            .await;
            return Ok(false);
        }
        // At the digest of the plan shown, and no other.
        params.plan = Some(plan.digest.clone());
        let (status, content, made) = match client.call(Request::SessionUndo(params)).await {
            Ok(Response::SessionUndo(SessionUndoResult::Restored(outcome))) => {
                let (status, content) = crate::undo::restored(&plan, &outcome, host, &cwd);
                (status, content, true)
            }
            Ok(_) => (
                ToolCallStatus::Failed,
                vec![ToolCallContent::text(
                    "The host answered something else; nothing is known to be restored.",
                )],
                false,
            ),
            Err(error) => (
                ToolCallStatus::Failed,
                vec![ToolCallContent::text(format!(
                    "Nothing was restored: {}. /undo or /redo shows the plan as it stands now.",
                    refusal(error)
                ))],
                false,
            ),
        };
        self.update(
            session_id,
            SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                tool_call_id,
                status: Some(status),
                content: Some(content),
                ..ToolCallUpdate::default()
            }),
        )
        .await;
        Ok(made)
    }

    /// The refusal of a prompt to the editor's `session_id` when the folder
    /// it was opened in no longer exists, checked as each prompt is sent,
    /// so a folder restored is worked in again.
    fn writable(&self, session_id: SessionId) -> Result<(), RpcError> {
        let cwd = self
            .state()
            .sessions
            .get(&session_id)
            .map(|session| session.cwd.clone());
        match cwd {
            Some(cwd) if !cwd.is_dir() => Err(folder_gone(&cwd)),
            _ => Ok(()),
        }
    }

    pub(crate) fn held(&self, session_id: SessionId) -> Result<(), RpcError> {
        if self.state().sessions.contains_key(&session_id) {
            Ok(())
        } else {
            Err(not_open(session_id))
        }
    }
}

/// Read every frame the connection delivers, in order, until it ends.
///
/// The client's own buffer drops frames when its reader falls behind; this
/// drains it into a queue of its own at once, so the order and the whole of
/// what is shown do not depend on how fast the editor reads.
async fn pump(me: Weak<Adapter>, client: Arc<Client>, mut events: EventStream) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let drain = tokio::spawn(async move {
        let mut warned = false;
        while let Some(frame) = events.next().await {
            if !warned && events.missed() > 0 {
                warned = true;
                tracing::warn!("frames from the host were dropped; reopen the session to see all");
            }
            if tx.send(frame).is_err() {
                break;
            }
        }
    });
    while let Some(frame) = rx.recv().await {
        let Some(adapter) = me.upgrade() else {
            break;
        };
        adapter.on_frame(&client, frame).await;
    }
    drain.abort();
    if let Some(adapter) = me.upgrade() {
        adapter.lost(&client).await;
    }
}

/// The largest file a person gave that a load gives back whole, in bytes. **Provisional**: a
/// photograph or a long document; one larger is named.
const LARGEST_GIVEN: u64 = 8 * 1024 * 1024;

/// A file the person gave with a message, as they gave it, and how many bytes that is: a picture and a
/// recording as such, any other whole. One larger than `most`, or that had a password, which it is
/// kept without, by its name.
async fn given(client: &Client, file: &session::GivenFile, most: u64) -> (ContentBlock, u64) {
    use base64::Engine as _;
    let name = oath_core::text::reveal(&file.name).into_owned();
    let named = || (ContentBlock::text(format!("\n\n(with {name})")), 0);
    if file.was_locked {
        return named();
    }
    let size = match client
        .call(Request::ArtifactGet(ArtifactGetParams {
            artifact_id: file.artifact_id,
            line_range: None,
            byte_range: Some(oath_protocol::command::ByteRange {
                offset: 0,
                length: 1,
            }),
        }))
        .await
    {
        Ok(Response::ArtifactGet(got)) => got.artifact.size,
        _ => return named(),
    };
    let Some(bytes) = read_bytes(client, file.artifact_id, size, most).await else {
        return named();
    };
    let data = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mime_type = file.media_type.clone();
    let content = if translate::IMAGE_TYPES.contains(&mime_type.as_str()) {
        ContentBlock::Image { data, mime_type }
    } else if mime_type.starts_with("audio/") {
        ContentBlock::Audio { data, mime_type }
    } else {
        ContentBlock::Resource {
            resource: crate::wire::EmbeddedBlob {
                uri: format!("artifact://{}/{name}", file.artifact_id),
                mime_type: (!mime_type.is_empty()).then_some(mime_type),
                blob: Some(data),
                text: None,
            },
        }
    };
    (content, size)
}

/// `content`, each link in it to an artifact in place of the artifact itself, whole: an editor cannot
/// open an address of this host's. One that is too long, or cannot be read, is named.
async fn embedded(client: &Client, content: Vec<ToolCallContent>) -> Vec<ToolCallContent> {
    use base64::Engine as _;
    let mut out = Vec::with_capacity(content.len());
    for one in content {
        let ToolCallContent::Content {
            content:
                ContentBlock::ResourceLink {
                    uri,
                    name,
                    mime_type,
                },
        } = &one
        else {
            out.push(one);
            continue;
        };
        let id = (uri.strip_prefix("artifact://")).and_then(|id| id.parse::<ArtifactId>().ok());
        let Some(id) = id else {
            out.push(one);
            continue;
        };
        let Some(bytes) = read_whole(client, id, MOST_EMBEDDED as u64).await else {
            out.push(ToolCallContent::text(format!(
                "{name}: it is artifact {id}"
            )));
            continue;
        };
        let (text, blob) = match String::from_utf8(bytes) {
            Ok(text) => (Some(text), None),
            Err(error) => {
                let bytes = error.into_bytes();
                (
                    None,
                    Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
                )
            }
        };
        out.push(ToolCallContent::text(name.clone()));
        out.push(ToolCallContent::Content {
            content: ContentBlock::Resource {
                resource: crate::wire::EmbeddedBlob {
                    uri: uri.clone(),
                    mime_type: mime_type.clone(),
                    blob,
                    text,
                },
            },
        });
    }
    out
}

/// An artifact whole, of at most `most` bytes.
async fn read_whole(client: &Client, artifact: ArtifactId, most: u64) -> Option<Vec<u8>> {
    let head = Request::ArtifactGet(ArtifactGetParams {
        artifact_id: artifact,
        line_range: None,
        byte_range: Some(oath_protocol::command::ByteRange {
            offset: 0,
            length: 1,
        }),
    });
    match client.call(head).await {
        Ok(Response::ArtifactGet(got)) => {
            read_bytes(client, artifact, got.artifact.size, most).await
        }
        _ => None,
    }
}

/// The `size` bytes of an artifact, read in `artifact.get`'s byte slices;
/// `None` when they cannot all be read, or the artifact holds other than
/// `size` bytes, or more than `most`.
async fn read_bytes(
    client: &Client,
    artifact: ArtifactId,
    size: u64,
    most: u64,
) -> Option<Vec<u8>> {
    use base64::Engine as _;
    if size > most {
        return None;
    }
    let mut bytes = Vec::new();
    loop {
        let Ok(Response::ArtifactGet(got)) = client
            .call(Request::ArtifactGet(ArtifactGetParams {
                artifact_id: artifact,
                line_range: None,
                byte_range: Some(oath_protocol::command::ByteRange {
                    offset: bytes.len() as u64,
                    length: size - bytes.len() as u64,
                }),
            }))
            .await
        else {
            return None;
        };
        if got.artifact.size != size {
            return None;
        }
        let slice = base64::engine::general_purpose::STANDARD
            .decode(got.bytes?.data)
            .ok()?;
        if slice.is_empty() || bytes.len() + slice.len() > size as usize {
            return (bytes.len() as u64 == size).then_some(bytes);
        }
        bytes.extend(slice);
        if bytes.len() as u64 == size {
            return Some(bytes);
        }
    }
}

/// Up to `max` bytes of a text artifact, and whether it was cut; `None`
/// when it cannot be read.
async fn read_text(client: &Client, artifact: ArtifactId, max: usize) -> Option<(String, bool)> {
    let mut text = String::new();
    let mut first = 1u64;
    loop {
        let Ok(Response::ArtifactGet(got)) = client
            .call(Request::ArtifactGet(ArtifactGetParams {
                artifact_id: artifact,
                line_range: Some((first, first + ARTIFACT_PAGE - 1)),
                byte_range: None,
            }))
            .await
        else {
            return (!text.is_empty()).then_some((text, true));
        };
        let count = got.lines.len() as u64;
        for line in got.lines {
            if text.len() + line.len() + 1 > max {
                return Some((text, true));
            }
            text.push_str(&line);
            text.push('\n');
        }
        if count < ARTIFACT_PAGE {
            return Some((text, false));
        }
        first += ARTIFACT_PAGE;
    }
}

/// The commands `session_id`'s person may run, from the host's listing:
/// each prompt of an MCP integration that takes part, the session's own
/// editor's servers' among them and no other session's. A server's descriptions
/// are its words, each on one line.
fn commands(
    extensions: &[oath_protocol::command::ExtensionEntry],
    session_id: SessionId,
) -> Vec<crate::wire::AvailableCommand> {
    let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut commands = Vec::new();
    for entry in extensions
        .iter()
        .filter(|entry| entry.takes_part && entry.session_id.is_none_or(|s| s == session_id))
    {
        for prompt in &entry.prompts {
            let hint: Vec<String> = prompt
                .arguments
                .iter()
                .map(|argument| {
                    if argument.required {
                        format!("{}=...", argument.name)
                    } else {
                        format!("[{}=...]", argument.name)
                    }
                })
                .chain(std::iter::once("[-- your words]".to_owned()))
                .collect();
            commands.push(crate::wire::AvailableCommand {
                name: format!("mcp.{}.{}", entry.name, prompt.name),
                description: format!(
                    "MCP prompt of {}, its server's words: {}",
                    entry.name,
                    one_line(
                        prompt
                            .description
                            .as_deref()
                            .or(prompt.title.as_deref())
                            .unwrap_or("no description")
                    )
                ),
                input: Some(crate::wire::CommandInput {
                    hint: hint.join(" "),
                }),
            });
        }
    }
    commands.sort_by(|a, b| a.name.cmp(&b.name));
    commands
}

/// What a prompt's `text` says, and how: to the turn at work, at once after
/// `/now`, or kept for the next after `/next`.
pub(crate) fn saying(text: &str) -> Result<(String, Saying), RpcError> {
    let after = |name| crate::undo::after(text, name);
    match (after("/now"), after("/next")) {
        (Some(""), _) | (_, Some("")) => Err(RpcError::invalid_params(
            "write what to say after it: `/now <words>` or `/next <words>`",
        )),
        (Some(words), _) => Ok((words.to_owned(), Saying::ToTurn { now: true })),
        (_, Some(words)) => Ok((words.to_owned(), Saying::Next)),
        (None, None) => Ok((text.to_owned(), Saying::ToTurn { now: false })),
    }
}

/// How the words of a prompt are said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Saying {
    /// To the turn at work, at once where `now`; as a prompt, where none is.
    ToTurn { now: bool },
    /// As a prompt, once the turn at work has ended.
    Next,
}

/// What was kept of a conversation that was made shorter, as its person reads it.
fn kept_words(kept: &oath_core::checkpoint::CheckpointBody) -> String {
    let mut words = format!("**{}**\n\n{}", kept.goal.trim(), kept.current_state.trim());
    for (name, lines) in [
        ("Done", &kept.completed_work),
        ("To do", &kept.pending_work),
        ("Not settled", &kept.unresolved),
        ("Held to", &kept.active_constraints),
        ("Files changed", &kept.files_changed),
    ] {
        if !lines.is_empty() {
            let lines: Vec<String> = lines.iter().map(|line| format!("- {line}")).collect();
            words.push_str(&format!("\n\n{name}:\n\n{}", lines.join("\n")));
        }
    }
    oath_core::text::reveal_keeping_lines(&words).into_owned()
}

/// As long as it takes: what is waited for ends by itself.
const ANY_TIME: std::time::Duration = std::time::Duration::MAX;

/// How long what a session is doing is waited for to stop as its editor closes it. **Provisional**:
/// a command is ended within five.
const TO_CLOSE: std::time::Duration = std::time::Duration::from_secs(10);

/// How often a prompt that waits for a turn to end, or to start, looks whether
/// it has. **Provisional**: nobody notices so short a wait, and it is a look at
/// this process's own state.
const LOOKED_AGAIN: std::time::Duration = std::time::Duration::from_millis(100);

/// What the person is asked in their editor about the files of one prompt.
struct Asking {
    adapter: Arc<Adapter>,
    session_id: SessionId,
    serial: u64,
}

#[async_trait::async_trait]
impl crate::giving::Asks for Asking {
    /// Asked in the editor as a call that waits for them.
    async fn anyway(&self, called: &str, why: &str) -> bool {
        const GIVE: &str = "give";
        let tool_call_id = format!("give_{}", oath_core::ids::ArtifactId::generate());
        let title = format!("Give {called} to the model?");
        let content = vec![ToolCallContent::text(format!(
            "{called} may hold a secret: {}. What the model is given leaves this computer, \
             unless the model runs on it.",
            oath_core::text::reveal(why)
        ))];
        self.adapter
            .update(
                self.session_id,
                SessionUpdate::ToolCall(ToolCall {
                    tool_call_id: tool_call_id.clone(),
                    title: title.clone(),
                    kind: ToolKind::Read,
                    status: ToolCallStatus::Pending,
                    ..ToolCall::default()
                }),
            )
            .await;
        let option = |id: &str, name: &str, kind| PermissionOption {
            option_id: id.to_owned(),
            name: name.to_owned(),
            kind,
        };
        let request = to_value(&RequestPermission {
            session_id: self.session_id.to_string(),
            tool_call: PermissionToolCall {
                tool_call_id: tool_call_id.clone(),
                title,
                status: ToolCallStatus::Pending,
                content,
                kind: None,
                locations: Vec::new(),
                raw_input: None,
            },
            options: vec![
                option(GIVE, "Give it", PermissionOptionKind::AllowOnce),
                option("leave", "Do not send it", PermissionOptionKind::RejectOnce),
            ],
        });
        let gives = self
            .adapter
            .asked_until_cancelled(self.serial, "session/request_permission", request)
            .await
            .and_then(|value| serde_json::from_value::<PermissionResponse>(value).ok())
            .is_some_and(|response| {
                matches!(
                    response.outcome,
                    crate::wire::PermissionOutcome::Selected { option_id } if option_id == GIVE
                )
            });
        self.adapter
            .update(
                self.session_id,
                SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                    tool_call_id,
                    status: Some(if gives {
                        ToolCallStatus::Completed
                    } else {
                        ToolCallStatus::Failed
                    }),
                    content: None,
                    ..ToolCallUpdate::default()
                }),
            )
            .await;
        gives
    }

    fn opens_pages(&self) -> bool {
        self.adapter.state().opens_pages
    }

    async fn declines_page(&self, id: &str, address: &str, message: &str) {
        let page = json!({
            "sessionId": self.session_id,
            "mode": "url",
            "elicitationId": id,
            "url": address,
            "message": message,
        });
        let agreed = self
            .adapter
            .asked_until_cancelled(self.serial, "elicitation/create", page)
            .await
            .is_some_and(|said| said["action"] == "accept");
        // Agreeing is to open the page, not to have typed there: from then on only the
        // prompt's cancel ends the wait.
        if agreed {
            self.adapter.until_cancelled(self.serial).await;
        }
    }

    async fn page_over(&self, id: &str) {
        self.adapter
            .peer
            .notify("elicitation/complete", json!({ "elicitationId": id }))
            .await;
    }
}

/// What a prompt's blocks say.
#[derive(Debug, Default, PartialEq, Eq)]
struct Prompted {
    /// The person's words.
    text: String,
    /// The text of the folder's files they attached, as their editor shows it.
    attachments: Vec<PromptAttachment>,
    /// The other files they gave.
    gifts: Vec<Gift>,
    /// Whether a file of the folder's was linked, which goes with the words as where it is.
    links: bool,
}

/// The most of a file's text that goes with the words themselves: a frame to the host holds
/// a mebibyte.
const TEXT_BESIDE: usize = 256 * 1024;

/// What a prompt's blocks say in a session of `folder`.
fn prompt_content(blocks: &[Value], folder: &Path) -> Result<Prompted, RpcError> {
    #[derive(Deserialize)]
    struct Text {
        text: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Link {
        uri: String,
        name: String,
        #[serde(default)]
        title: Option<String>,
    }
    #[derive(Deserialize)]
    struct Embedded {
        resource: Resource,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Resource {
        uri: String,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        blob: Option<String>,
        #[serde(default)]
        mime_type: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Media {
        data: String,
        mime_type: String,
        #[serde(default)]
        uri: Option<String>,
    }
    let mut words = Vec::new();
    let mut said = Prompted::default();
    let mut beside = 0;
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => words.push(parse::<Text>(block.clone())?.text),
            // A pointer the agent may follow with its own tools, but for a file it could
            // not reach, which the person gives by linking it.
            Some("resource_link") => {
                let link = parse::<Link>(block.clone())?;
                if let Some(path) = crate::giving::from_elsewhere(&link.uri, folder) {
                    said.gifts.push(Gift::at(path));
                    continue;
                }
                said.links = true;
                words.push(format!(
                    "(Linked: {} at {})",
                    link.title.unwrap_or(link.name),
                    link.uri
                ));
            }
            Some("resource") => {
                let Resource {
                    uri,
                    text,
                    blob,
                    mime_type,
                } = parse::<Embedded>(block.clone())?.resource;
                match (text, blob) {
                    // The folder's own go with the words by where they are, which is what
                    // the agent's tools call them.
                    (Some(text), _)
                        if beside + text.len() <= TEXT_BESIDE
                            && crate::giving::of_folder(&uri, folder) =>
                    {
                        beside += text.len();
                        said.attachments.push(PromptAttachment {
                            uri,
                            media_type: mime_type,
                            text,
                        });
                    }
                    (Some(text), _) => said.gifts.push(Gift::sent(
                        Some(&uri),
                        mime_type.as_deref().or(Some("text/plain")),
                        text.into_bytes(),
                    )),
                    (None, Some(blob)) => {
                        said.gifts
                            .push(Gift::encoded(Some(&uri), mime_type.as_deref(), &blob)?)
                    }
                    (None, None) => {
                        return Err(RpcError::invalid_params(
                            "a resource holds its text or its bytes",
                        ));
                    }
                }
            }
            Some("image" | "audio") => {
                let media = parse::<Media>(block.clone())?;
                said.gifts.push(Gift::encoded(
                    media.uri.as_deref(),
                    Some(&media.mime_type),
                    &media.data,
                )?);
            }
            other => {
                return Err(RpcError::invalid_params(format!(
                    "a content block of type {} is not taken",
                    other.unwrap_or("(none)")
                )));
            }
        }
    }
    said.text = words.join("\n\n");
    Ok(said)
}

/// The MCP servers an editor passes, as the host is offered them: stdio and
/// HTTP, the two this adapter advertises.
fn servers(values: &[Value]) -> Result<Vec<EditorServer>, RpcError> {
    #[derive(Deserialize)]
    struct Stdio {
        name: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: Vec<Named>,
    }
    #[derive(Deserialize)]
    struct Http {
        name: String,
        url: String,
        #[serde(default)]
        headers: Vec<Named>,
    }
    #[derive(Deserialize)]
    struct Named {
        name: String,
        value: String,
    }
    let held = |named: Vec<Named>| {
        named
            .into_iter()
            .map(|n| NamedValue {
                name: n.name,
                value: n.value,
            })
            .collect()
    };
    values
        .iter()
        .map(|value| match value.get("type").and_then(Value::as_str) {
            None | Some("stdio") => {
                let server: Stdio = parse(value.clone())?;
                Ok(EditorServer::Stdio {
                    name: server.name,
                    command: server.command,
                    args: server.args,
                    env: held(server.env),
                })
            }
            Some("http") => {
                let server: Http = parse(value.clone())?;
                Ok(EditorServer::Http {
                    name: server.name,
                    url: server.url,
                    headers: held(server.headers),
                })
            }
            Some(other) => Err(RpcError::invalid_params(format!(
                "an MCP server of type {other} is not taken; this agent takes stdio and http"
            ))),
        })
        .collect()
}

/// What this adapter calls itself to the host: its own name and the
/// editor's, which says where an answer came from and authorizes nothing,
/// within the bound the host records.
fn client_name(editor: Option<&Implementation>) -> String {
    let Some(editor) = editor else {
        return CLIENT_NAME.to_owned();
    };
    // Every control character and every character no person can see left
    // out, by the table `oath_core::text` keeps, so the name the host records
    // holds nothing it would refuse and hides nothing.
    let shown: String = editor
        .title
        .as_deref()
        .unwrap_or(&editor.name)
        .chars()
        .filter(|c| !oath_core::text::is_revealed(*c))
        .collect();
    let shown = shown.trim();
    if shown.is_empty() {
        return CLIENT_NAME.to_owned();
    }
    let room = MAX_CLIENT_NAME_BYTES - CLIENT_NAME.len() - " ()".len();
    let mut end = shown.len().min(room);
    while !shown.is_char_boundary(end) {
        end -= 1;
    }
    format!("{CLIENT_NAME} ({})", &shown[..end])
}

/// A session's history as undo sees it, from the host: what the session
/// continues in, and the turns and restores an undo and a redo are named from.
async fn listing(client: &Client, session_id: SessionId) -> Result<RestorePointListing, RpcError> {
    match client
        .call(Request::SessionRestorePoints(SessionRestorePointsParams {
            session_id,
        }))
        .await
        .map_err(host_error)?
    {
        Response::SessionRestorePoints(listing) => Ok(*listing),
        _ => Err(mismatched("session.restore_points")),
    }
}

/// The host's refusal of a restore as its tool call says it: revealed,
/// since a refusal may quote a path or a name.
fn refusal(error: ClientError) -> String {
    oath_core::text::reveal(&host_error(error).message).into_owned()
}

/// The refusal of a request for the editor's `session_id` whose
/// continuation, `deleted`, was deleted: nothing is sent.
fn deleted_continuation(session_id: SessionId, deleted: SessionId) -> RpcError {
    RpcError::invalid_params(format!(
        "session {deleted}, where a restore continued this session's conversation, was deleted, \
         so nothing is sent; session {session_id} stays archived: `oath session unarchive \
         {session_id}` brings it back, or open a new session"
    ))
}

/// What the person is told when the editor's session goes on in another.
fn continued(continues: SessionId) -> Notice {
    Notice {
        severity: "info",
        title: format!("This session's conversation continues in session {continues}"),
        description: Some(
            "A restore took it there: what this editor shows after the point it went back to is \
             no longer the agent's."
                .to_owned(),
        ),
    }
}

/// The folder an editor named, as a session's recorded folder is judged:
/// canonical where it exists, and `true` beside it; where it does not, its
/// nearest ancestor that exists made canonical with the rest joined to it
/// as named, and `false`. `None` where it cannot be read, or where the part
/// that does not exist names a `..`, since which folder that is cannot be
/// known; a `..` in the part that exists is resolved with it.
fn named_folder(cwd: &Path) -> Option<(PathBuf, bool)> {
    match std::fs::canonicalize(cwd) {
        Ok(path) => return Some((path, true)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let mut missing = Vec::new();
    let mut ancestor = cwd;
    let found = loop {
        // A `..` has no name: which folder it is cannot be known.
        missing.push(ancestor.file_name()?.to_owned());
        ancestor = ancestor.parent()?;
        match std::fs::canonicalize(ancestor) {
            Ok(found) => break found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    };
    Some((
        missing
            .iter()
            .rev()
            .fold(found, |path, name| path.join(name)),
        false,
    ))
}

/// The refusal of a session that is named with a folder it does not work in.
fn works_elsewhere(session_id: SessionId, cwd: &Path) -> RpcError {
    RpcError::invalid_params(format!(
        "session {session_id} does not work in {}",
        cwd.display()
    ))
}

/// Refuse options given with a session that say no value, or say one option twice: the whole request is then
/// refused, before anything of it is done.
fn well_formed(given: &[crate::wire::InitialOption]) -> Result<(), RpcError> {
    for (nth, one) in given.iter().enumerate() {
        let is_one = match one.kind.as_deref() {
            Some("boolean") => one.value.is_boolean(),
            _ => one.value.is_string(),
        };
        if !is_one {
            return Err(RpcError::invalid_params(
                "an option given with a session has a value of another type than it says",
            ));
        }
        if given[..nth]
            .iter()
            .any(|before| before.config_id == one.config_id)
        {
            return Err(RpcError::invalid_params(
                "an option is given twice with a session",
            ));
        }
    }
    Ok(())
}

/// The refusal of a prompt in a session whose folder `cwd` is gone. The design
/// words send the person to fork the session into a folder that exists; a fork
/// keeps its parent's folder (`session.fork` takes none), so they say what can
/// be done instead.
fn folder_gone(cwd: &Path) -> RpcError {
    RpcError::invalid_params(format!(
        "the folder {} no longer exists, so this session is read only here: restore the \
         folder to go on, or start a new session in a folder that exists",
        oath_core::text::reveal(&cwd.display().to_string())
    ))
}

/// Why a daemon held a session's task for its person, in the editor's
/// words: the store restored from a backup, named by when it was taken; its
/// host down an hour or more; or its turns interrupted too many times in a row.
pub(crate) fn held_words(held: &oath_protocol::dto::HeldTask) -> String {
    use oath_protocol::dto::ContinuationHeldReason as Reason;
    match held.reason {
        Reason::Restored => match held.backup_taken_at {
            Some(taken) => {
                let text = taken.to_rfc3339();
                format!(
                    "the store was restored from a backup taken {} UTC",
                    text.get(..16).unwrap_or(&text).replacen('T', " ", 1)
                )
            }
            None => "the store was restored from a backup".to_owned(),
        },
        Reason::DownTooLong => "its host was down for an hour or more".to_owned(),
        Reason::InterruptedRepeatedly => format!(
            "its last {} turns were each interrupted, so it is not continued by itself",
            held.in_a_row
        ),
    }
}

/// A session's title in the editor's list: what it is called, marked when its folder no longer exists or its records cannot be
/// read, or its task waits for its person.
fn listed_title(summary: &oath_protocol::dto::SessionSummary) -> Option<String> {
    let mut title = summary
        .called()
        .map(|called| oath_core::text::reveal(called).into_owned());
    let mut mark = |words: String| {
        title = Some(match title.take() {
            Some(title) => format!("{title} ({words})"),
            None => format!("({words})"),
        });
    };
    if let Some(why) = &summary.unreadable {
        mark(format!(
            "its records cannot be read: {}",
            oath_core::text::reveal(why)
        ));
    }
    if summary
        .workspace
        .as_deref()
        .is_some_and(|folder| !Path::new(folder).is_dir())
    {
        mark("its folder no longer exists".to_owned());
    }
    if let Some(held) = &summary.held {
        mark(format!("waiting for you: {}", held_words(held)));
    }
    title
}

/// `initialize`'s parameters by the names this version has for them, where the editor wrote them by
/// the next one's.
fn by_this_versions_names(mut params: Value) -> Value {
    if let Some(params) = params.as_object_mut() {
        for (theirs, ours) in [
            ("capabilities", "clientCapabilities"),
            ("info", "clientInfo"),
        ] {
            if !params.contains_key(ours)
                && let Some(said) = params.remove(theirs)
            {
                params.insert(ours.to_owned(), said);
            }
        }
    }
    params
}

fn folder(cwd: &str) -> Result<PathBuf, RpcError> {
    let path = PathBuf::from(cwd);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(RpcError::invalid_params("cwd is an absolute path"))
    }
}

fn session_id(text: &str) -> Result<SessionId, RpcError> {
    text.parse()
        .map_err(|_| RpcError::not_found(format!("there is no session {text}")))
}

fn not_open(session_id: SessionId) -> RpcError {
    RpcError::not_found(format!(
        "session {session_id} is not open here; load or resume it first"
    ))
}

fn parse<T: DeserializeOwned>(params: Value) -> Result<T, RpcError> {
    serde_json::from_value(params).map_err(|error| RpcError::invalid_params(error.to_string()))
}

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

pub(crate) fn mismatched(method: &str) -> RpcError {
    RpcError::internal(format!("the host answered {method} with something else"))
}

/// The host's refusal, as the editor is told it: what it names that does
/// not exist, what it was asked that it would not take, or neither.
pub(crate) fn host_error(error: ClientError) -> RpcError {
    match error {
        ClientError::Server(error) => RpcError::new(
            match error.code {
                ProtocolErrorCode::NotFound => code::RESOURCE_NOT_FOUND,
                ProtocolErrorCode::InvalidRequest | ProtocolErrorCode::Conflict => {
                    code::INVALID_PARAMS
                }
                _ => code::INTERNAL_ERROR,
            },
            error.message,
        ),
        other => RpcError::internal(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A restore's refusal the editor is shown is revealed.
    #[test]
    fn a_restores_refusal_the_editor_is_shown_is_revealed() {
        let said = refusal(ClientError::Server(
            oath_protocol::error::ProtocolError::new(
                ProtocolErrorCode::Conflict,
                "a\u{202E}b changed\r",
            ),
        ));
        assert_eq!(said, "a\\u{202E}b changed\\r");
    }

    // The name an answer records is held to the host's bound, with nothing in
    // it the host would refuse.
    #[test]
    fn the_name_the_host_records_says_which_editor_and_stays_in_bounds() {
        assert_eq!(client_name(None), CLIENT_NAME);
        let zed = Implementation {
            name: "zed".into(),
            version: "1".into(),
            title: Some("Zed\u{7}\u{202E}\u{E0041}".into()),
        };
        // Nor a character no person can see.
        assert_eq!(client_name(Some(&zed)), "oath acp (Zed)");
        let long = Implementation {
            name: "é".repeat(200),
            version: "1".into(),
            title: None,
        };
        let name = client_name(Some(&long));
        assert!(name.len() <= MAX_CLIENT_NAME_BYTES, "{}", name.len());
        assert!(name.ends_with(')'));
    }

    // Each prompt of an integration that takes part is offered as a command,
    // `mcp.<integration>.<prompt>`, hinting its arguments; an editor's server
    // only to its own session, and nothing of one that does not take part.
    #[test]
    fn prompts_are_offered_as_commands_to_their_session_alone() {
        let mine = SessionId::generate();
        let entry = |name: &str, takes_part: bool, session_id: Option<SessionId>| {
            serde_json::from_value::<oath_protocol::command::ExtensionEntry>(json!({
                "extension_id": oath_core::ids::ExtensionId::generate(),
                "class": "EXTERNAL_INTEGRATION", "publisher": "user", "name": name,
                "version": "0.0.0", "digest": "blake3:00", "source": "USER",
                "status": "AVAILABLE", "shown_as": name, "workspace_id": null,
                "enabled_digest": null, "installed_version": null, "found": true,
                "takes_part": takes_part, "transport": null, "launch": null, "tools": [],
                "session_id": session_id,
                "prompts": [{"name": "triage", "description": "Triage\nan issue.",
                             "arguments": [{"name": "issue", "required": true},
                                           {"name": "tone", "required": false}]}],
            }))
            .unwrap()
        };
        let offered = commands(
            &[
                entry("tracker", true, None),
                entry("off", false, None),
                entry("theirs", true, Some(SessionId::generate())),
                entry("ours", true, Some(mine)),
            ],
            mine,
        );
        let names: Vec<&str> = offered.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["mcp.ours.triage", "mcp.tracker.triage"]);
        assert_eq!(
            offered[1].input.as_ref().unwrap().hint,
            "issue=... [tone=...] [-- your words]"
        );
        assert!(offered[1].description.ends_with("Triage an issue."));
    }

    #[test]
    fn a_prompt_is_the_persons_words_and_the_files_they_attached() {
        let folder = Path::new("/p");
        let said = prompt_content(
            &[
                json!({ "type": "text", "text": "Explain this" }),
                json!({ "type": "resource", "resource": {
                "uri": "file:///p/src/a.rs", "mimeType": "text/x-rust", "text": "fn a() {}" } }),
                json!({ "type": "resource_link", "uri": "file:///p/b.rs", "name": "b.rs" }),
                json!({ "type": "image", "mimeType": "image/png", "data": "iVBORw==" }),
                json!({ "type": "resource", "resource": {
                "uri": "file:///p/plan.pdf", "mimeType": "application/pdf", "blob": "JVBERg==" } }),
                // Not the folder's, or too large to go beside the words: given as a file.
                json!({ "type": "resource", "resource": {
                "uri": "zed:///agent/rule/style.md", "text": "Be brief." } }),
                json!({ "type": "resource", "resource": {
                "uri": "file:///p/log.txt", "text": "x".repeat(TEXT_BESIDE) } }),
            ],
            folder,
        )
        .unwrap();
        assert_eq!(
            said.text,
            "Explain this\n\n(Linked: b.rs at file:///p/b.rs)"
        );
        assert_eq!(
            said.gifts,
            [
                Gift::sent(None, Some("image/png"), b"\x89PNG".to_vec()),
                Gift::sent(Some("plan.pdf"), None, b"%PDF".to_vec()),
                Gift::sent(Some("style.md"), None, b"Be brief.".to_vec()),
                Gift::sent(Some("log.txt"), None, vec![b'x'; TEXT_BESIDE]),
            ]
        );
        assert_eq!(
            said.attachments,
            [PromptAttachment {
                uri: "file:///p/src/a.rs".into(),
                media_type: Some("text/x-rust".into()),
                text: "fn a() {}".into(),
            }]
        );
        for refused in [
            json!({ "type": "image", "mimeType": "image/png", "data": "" }),
            json!({ "type": "resource", "resource": { "uri": "file:///p/x" } }),
            json!({ "type": "video" }),
        ] {
            assert_eq!(
                prompt_content(&[refused], folder).unwrap_err().code,
                code::INVALID_PARAMS
            );
        }
    }

    #[test]
    fn an_editors_servers_are_read_as_stdio_or_http_and_nothing_else() {
        let read = servers(&[
            json!({ "name": "fs", "command": "/usr/bin/fs-mcp", "args": ["--stdio"], "env": [] }),
            json!({ "type": "http", "name": "issues", "url": "https://x.example/mcp",
                    "headers": [{ "name": "Authorization", "value": "Bearer t" }] }),
        ])
        .unwrap();
        assert!(matches!(&read[0], EditorServer::Stdio { name, .. } if name == "fs"));
        assert!(matches!(&read[1], EditorServer::Http { headers, .. } if headers.len() == 1));
        let refused =
            servers(&[json!({ "type": "sse", "name": "e", "url": "https://x", "headers": [] })]);
        assert_eq!(refused.unwrap_err().code, code::INVALID_PARAMS);
    }

    // A folder an editor names is judged as the session's recorded folder is,
    // canonical; one that no longer exists by its nearest ancestor that does,
    // and never through a `..` in the part that is gone.
    #[test]
    fn a_named_folder_that_is_gone_is_judged_by_its_nearest_ancestor() {
        assert_eq!(
            named_folder(Path::new("/usr/../usr")),
            Some((PathBuf::from("/usr"), true))
        );
        let gone = Path::new("/oath-acp-no-such-folder/a/b");
        assert_eq!(named_folder(gone), Some((gone.to_path_buf(), false)));
        assert_eq!(
            named_folder(Path::new("/oath-acp-no-such-folder/../etc")),
            None
        );
        assert_eq!(
            named_folder(Path::new("/usr/../oath-acp-no-such-folder")),
            Some((PathBuf::from("/oath-acp-no-such-folder"), false))
        );
    }

    // A listed session's title is its objective, marked when its folder no
    // longer exists or its records cannot be read; one with neither has none.
    #[test]
    fn a_listed_sessions_title_is_its_objective_marked_when_its_folder_is_gone() {
        use oath_core::ids::PrincipalId;
        use oath_core::time::Timestamp;
        let summary = oath_protocol::dto::SessionSummary {
            title: None,
            session_id: SessionId::generate(),
            principal_id: PrincipalId::generate(),
            status: oath_protocol::dto::SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            workspace: Some("/".to_owned()),
            objective: Some("fix the \u{202E}parser".to_owned()),
            unreadable: None,
            held: None,
        };
        assert_eq!(
            listed_title(&summary).as_deref(),
            Some("fix the \\u{202E}parser")
        );
        let gone = oath_protocol::dto::SessionSummary {
            workspace: Some("/oath-acp-no-such-folder".to_owned()),
            objective: Some("fix the parser".to_owned()),
            ..summary.clone()
        };
        assert_eq!(
            listed_title(&gone).as_deref(),
            Some("fix the parser (its folder no longer exists)")
        );
        let unread = oath_protocol::dto::SessionSummary {
            objective: None,
            unreadable: Some("its records do not decode".to_owned()),
            ..summary.clone()
        };
        assert_eq!(
            listed_title(&unread).as_deref(),
            Some("(its records cannot be read: its records do not decode)")
        );
        let bare = oath_protocol::dto::SessionSummary {
            objective: None,
            ..summary.clone()
        };
        assert_eq!(listed_title(&bare), None);
        // One whose task is held because the store was restored says so, naming
        // the backup's time.
        let held = oath_protocol::dto::HeldTask {
            task_id: oath_core::ids::TaskId::generate(),
            turn_id: oath_core::ids::TurnId::generate(),
            reason: oath_protocol::dto::ContinuationHeldReason::Restored,
            down_seconds: None,
            in_a_row: 1,
            backup_taken_at: Some(Timestamp::parse_rfc3339("2026-11-01T09:30:41Z").unwrap()),
        };
        let restored = oath_protocol::dto::SessionSummary {
            objective: Some("fix the parser".to_owned()),
            held: Some(held.clone()),
            ..summary.clone()
        };
        assert_eq!(
            listed_title(&restored).as_deref(),
            Some(
                "fix the parser (waiting for you: the store was restored from a backup taken \
                 2026-11-01 09:30 UTC)"
            )
        );
    }

    // The refusal of a prompt where the folder is gone names the folder and
    // says what to do, revealing what no person can see in its name.
    #[test]
    fn a_prompt_where_the_folder_is_gone_is_refused_naming_it() {
        let refused = folder_gone(Path::new("/home/p/gone\u{202E}"));
        assert_eq!(refused.code, code::INVALID_PARAMS);
        assert!(
            refused
                .message
                .starts_with("the folder /home/p/gone\\u{202E} no longer exists"),
            "{}",
            refused.message
        );
        assert!(refused.message.contains("read only"), "{}", refused.message);
    }
}
