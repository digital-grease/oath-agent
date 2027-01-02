//! A turn run from a script: its exit code, its JSON lines, `--no-wait`,
//! `--detach` and a prompt read from standard input.
//!
//! # The exit codes
//!
//! One closed table, [`EXIT_CODES`], for every command that runs a turn
//! (`oath session prompt`, `resume` and `answer`), the one
//! `guide/headless.md` shows: the conformance script holds the two equal.
//! A turn's code comes from its outcome and, for a failed one, from the
//! classes of the attempts its ending names ([`turn_code`]); a command that
//! stops before its turn runs takes its code from its error
//! ([`error_code`]), the same through a daemon as in process: a
//! configuration a daemon's start refuses is `3` whether the command
//! refused it before starting one or the daemon did
//! ([`crate::daemon::NotStarted`]). `oath doctor` keeps its own `0`, `1`
//! and `2`.
//!
//! # Through a daemon
//!
//! A prompt, a resume or an answer through a daemon waits for the turn it
//! starts or lets go on to end, printing what the turn shows as the line
//! shell would, and exits by the table ([`watch`], [`answer`]). A resume
//! and an answer follow the session's current turn, which goes on under
//! its own identity with no `turn.started` ([`Watch::continues`]). The daemon answers `session.prompt` and
//! `session.resume` once their turn has stopped running, completed or
//! waiting, so the command follows the frames of a session it attached to
//! before asking, and, once answered, replays from where it attached to a
//! `session.caught_up`, so a frame the live stream had not yet delivered is
//! not missed. A turn that comes to wait on its person is waited through:
//! the question is printed once, it may be answered from anywhere, and the
//! turn the daemon then continues is followed in its place. With
//! `--no-wait` the command ends there instead, with `6`, the turn left
//! waiting. A wait on a process or a child is no person's and is waited
//! through either way. `--detach` returns once the prompt is recorded.
//!
//! A person's Ctrl-C cancels the turn followed, as it does in process: the first sends `session.cancel`
//! and the command follows the turn to its end, `130`; a turn the request starts after that is cancelled
//! too; a second ends the command at once. Before it, Ctrl-C ended the command and left the turn running
//! in the daemon, which the person had meant to stop.
//!
//! # In process
//!
//! The command's own host ends with it, so a turn that comes to wait is
//! left waiting and the command ends: with `6` under `--no-wait`, and `0`
//! otherwise, as before this table, saying how to answer.
//!
//! A choice: `0` for an in-process wait without `--no-wait`. `6` is for a wait with `--no-wait`;
//! without it the command would wait, which a host that ends with the command cannot do. Every
//! test that drives an approval in process relies on the `0`; the daemon, the default, waits.

use std::io::{IsTerminal as _, Read as _};
use std::sync::Arc;

use oath_core::ids::{SessionId, TurnId};
use oath_protocol::client::{Client, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCancelParams, SessionDetachParams,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{ProviderErrorClass, SessionSnapshot, TurnEndingSummary, TurnOutcome};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use oath_protocol::transport::Endpoint;
use serde_json::{Value, json};

use crate::CliError;

/// What a first Ctrl-C says, in process or through a daemon.
pub(crate) const CANCELLING: &str = "oath: cancelling the turn; a question it waits on is \
                                     withdrawn, and a call held for a sign-in is not sent \
                                     (Ctrl-C again ends the command now)";

/// The turn completed.
pub(crate) const COMPLETED: u8 = 0;
/// An internal error: anything no other code classes.
pub(crate) const INTERNAL: u8 = 1;
/// The command line was not one the command takes.
pub(crate) const USAGE: u8 = 2;
/// A configuration file was refused, or no deployment is declared.
pub(crate) const CONFIGURATION: u8 = 3;
/// A credential was refused, or a sign-in is needed.
pub(crate) const AUTHENTICATION: u8 = 4;
/// Policy refused what the turn could not go on without.
pub(crate) const POLICY: u8 = 5;
/// The turn waits on its person, under `--no-wait`.
pub(crate) const WAITING: u8 = 6;
/// The turn failed.
pub(crate) const FAILED: u8 = 7;
/// A rate or plan limit: try later.
pub(crate) const LIMITED: u8 = 8;
/// A budget ran out.
pub(crate) const BUDGET: u8 = 9;
/// The model declined to answer.
pub(crate) const REFUSED: u8 = 10;
/// Interrupted: by the person, or by its host's stop.
pub(crate) const INTERRUPTED: u8 = 130;
/// Standard output or standard error was closed under the command, as
/// every command ends then ([`crate::closed_output`]): 128 and `SIGPIPE`'s
/// 13, as a shell reports a program that signal stopped.
pub(crate) const CLOSED_OUTPUT: u8 = 141;

/// Every exit code a command that runs a turn ends with, and what it means,
/// in the words `guide/headless.md`'s table gives. Closed: a test and the
/// conformance script hold the guide's table to it.
pub(crate) const EXIT_CODES: &[(u8, &str)] = &[
    (COMPLETED, "the turn completed"),
    (INTERNAL, "an internal error, anything not classed below"),
    (USAGE, "the command line was not one the command takes"),
    (
        CONFIGURATION,
        "a configuration file was refused, or no deployment is declared",
    ),
    (
        AUTHENTICATION,
        "a credential was refused, or a sign-in is needed",
    ),
    (
        POLICY,
        "policy refused what the turn could not go on without",
    ),
    (
        WAITING,
        "the turn waits on you (an approval, a question, a sign-in or a pause), with --no-wait",
    ),
    (FAILED, "the turn failed"),
    (LIMITED, "a rate or plan limit: try later"),
    (BUDGET, "a budget ran out"),
    (REFUSED, "the model declined to answer"),
    (INTERRUPTED, "interrupted, by you or by its host's stop"),
    (
        CLOSED_OUTPUT,
        "its output was closed before it was done, as `head` closes it",
    ),
];

/// What `code` means, in the table's words.
#[must_use]
pub(crate) fn meaning(code: u8) -> &'static str {
    EXIT_CODES
        .iter()
        .find(|(known, _)| *known == code)
        .map_or("an exit code outside the table", |(_, words)| words)
}

/// The most a prompt read from standard input may hold.
///
/// **Provisional**: a log or a diff, not a dataset, which belongs in an
/// artifact.
pub(crate) const STDIN_PROMPT_BYTES: usize = 1024 * 1024;

/// How long a command whose request was answered waits for the turn it
/// started to show, before it asks the daemon what ran.
///
/// **Provisional**: the frames of a turn that stopped are committed before
/// the answer is sent, so they are already on their way; the catch-up after
/// it is what is relied on, and this only spares it for a turn that is.
const AFTER_ANSWER: std::time::Duration = std::time::Duration::from_secs(5);

/// How a command that runs a turn reports it.
#[derive(Debug, Default, Clone, Copy, clap::Args)]
pub(crate) struct TurnOutput {
    /// Write JSON lines to standard output: one record for each event the
    /// turn shows, and a last `result` record with its outcome, why it
    /// ended, its usage and the exit code. Other text goes to standard
    /// error.
    #[arg(long)]
    pub(crate) json: bool,

    /// When the turn comes to wait on you (an approval, a question, a
    /// sign-in or a pause), end at once with exit code 6, the turn left
    /// waiting: answer it from anywhere and it goes on.
    #[arg(long)]
    pub(crate) no_wait: bool,
}

/// The exit code of a turn that ended `outcome`, why the ending says.
///
/// A failed turn whose attempts include a refused credential is `4`, since
/// only its person can fix that; one whose attempts include a rate or a
/// plan's limit, and no refused credential, is `8`, so a scheduler knows to
/// try later; any other failure `7`. A turn that waits is `6` here; whether
/// the command ends on it is [`TurnOutput::no_wait`]'s.
#[must_use]
pub(crate) fn turn_code(outcome: TurnOutcome, ending: Option<&TurnEndingSummary>) -> u8 {
    match outcome {
        TurnOutcome::TaskComplete | TurnOutcome::TurnComplete => COMPLETED,
        TurnOutcome::Waiting => WAITING,
        TurnOutcome::Cancelled | TurnOutcome::Interrupted => INTERRUPTED,
        TurnOutcome::PolicyBlocked => POLICY,
        TurnOutcome::BudgetExhausted => BUDGET,
        TurnOutcome::Refused => REFUSED,
        TurnOutcome::Failed => {
            let classes: Vec<ProviderErrorClass> = ending
                .map(|ending| ending.attempts.iter().map(|a| a.error_class).collect())
                .unwrap_or_default();
            if classes.iter().any(|class| {
                matches!(
                    class,
                    ProviderErrorClass::Authentication
                        | ProviderErrorClass::Authorization
                        | ProviderErrorClass::Billing
                )
            }) {
                AUTHENTICATION
            } else if classes.iter().any(|class| {
                matches!(
                    class,
                    ProviderErrorClass::RateLimit | ProviderErrorClass::UsageLimit
                )
            }) {
                LIMITED
            } else {
                FAILED
            }
        }
    }
}

/// The exit code of a command that runs a turn and stopped on `error`.
#[must_use]
pub(crate) fn error_code(error: &CliError) -> u8 {
    match error {
        CliError::Ended { code, .. } => *code,
        CliError::Usage(_)
        | CliError::Unresolved(_)
        | CliError::UnknownReasoning(_)
        | CliError::ScopeRequired
        | CliError::LimitsRequired => USAGE,
        CliError::ModelRequired(_)
        | CliError::NoModel(_)
        | CliError::DaemonConfiguration(_)
        | CliError::Runtime(oath_runtime::RuntimeError::Configuration(_)) => CONFIGURATION,
        CliError::Account(_) => AUTHENTICATION,
        CliError::Runtime(oath_runtime::RuntimeError::Capability(_)) => POLICY,
        // A backup not taken or not restored is `oath backup`'s and `oath
        // restore`'s, which run no turn and so end `1` as every such
        // command does (`runs_a_turn`); named here so a turn's command that
        // ever meets one ends `1` too, by decision rather than by default.
        CliError::Backup(_) => INTERNAL,
        _ => INTERNAL,
    }
}

/// The prompt a command was given: its instruction, or standard input when
/// the instruction is `-`, or when there is none and standard input is not
/// a terminal; nothing when an MCP prompt is invoked with no words.
///
/// # Errors
///
/// [`CliError::Usage`] for no prompt at all, an empty one read, or one past
/// [`STDIN_PROMPT_BYTES`] or not UTF-8.
pub(crate) fn prompt_text(instruction: Option<&str>, invokes: bool) -> Result<String, CliError> {
    match instruction {
        Some("-") => read_prompt(std::io::stdin().lock()),
        Some(text) => Ok(text.to_owned()),
        None if invokes => Ok(String::new()),
        None if std::io::stdin().is_terminal() => Err(CliError::Usage(
            "say what to ask: give it as the instruction, as `-` to read it from standard \
             input, or pipe it in"
                .to_owned(),
        )),
        None => read_prompt(std::io::stdin().lock()),
    }
}

/// A prompt read from `input`, to [`STDIN_PROMPT_BYTES`].
fn read_prompt(input: impl std::io::Read) -> Result<String, CliError> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(STDIN_PROMPT_BYTES).unwrap_or(u64::MAX);
    input
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            what: "standard input".to_owned(),
            source,
        })?;
    if bytes.len() > STDIN_PROMPT_BYTES {
        return Err(CliError::Usage(format!(
            "standard input holds more than {} KiB, the most a prompt takes; put a larger text \
             in a file the agent can read",
            STDIN_PROMPT_BYTES / 1024
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::Usage("standard input is not UTF-8 text, so it was not sent".to_owned())
    })?;
    if text.trim().is_empty() {
        return Err(CliError::Usage(
            "standard input held no prompt, so nothing was sent".to_owned(),
        ));
    }
    Ok(text)
}

/// Write one JSON line to standard output.
pub(crate) fn record(value: &Value) {
    println!("{value}");
}

/// The record a frame is under `--json`: its event, its position, its turn,
/// the line the shell would show for it and its body, as the client
/// protocol carries it.
#[must_use]
pub(crate) fn frame_record(frame: &EventFrame) -> Value {
    let mut record = json!({
        "type": "event",
        "event": frame.event.as_str(),
        "text": oath_tui::render::describe(frame).trim_start(),
        "data": frame.data,
    });
    if let Some(cursor) = frame.cursor {
        record["cursor"] = json!(cursor.to_string());
    }
    if let Some(turn) = frame.turn_id {
        record["turn"] = json!(turn);
    }
    record
}

/// The last record under `--json`.
#[must_use]
pub(crate) fn result_record(session: SessionId, ended: &Ended, exit_code: u8) -> Value {
    json!({
        "type": "result",
        "session": session,
        "turn": ended.turn,
        "outcome": ended.outcome,
        "ending": ended.ending,
        "usage": ended.usage,
        "exit_code": exit_code,
    })
}

/// Whether the shell would show `frame` as more than its event's name: what
/// a person's text shows of a turn through a daemon, the rest behind
/// `--json`.
fn shown(frame: &EventFrame) -> Option<String> {
    oath_tui::render::words(frame)
}

/// How a turn ended, as its `turn.completed` says.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Ended {
    /// The turn.
    pub(crate) turn: Option<TurnId>,
    /// Its outcome; `None` when no turn ran.
    pub(crate) outcome: Option<TurnOutcome>,
    /// Why it ended, as the wire carries it.
    pub(crate) ending: Option<Value>,
    /// What it used, as the wire carries it; `None` where the frame has none:
    /// a turn whose usage could not be read, or one an older host recorded.
    pub(crate) usage: Option<Value>,
}

impl Ended {
    /// From a `turn.completed` frame's body.
    #[must_use]
    pub(crate) fn of(turn: Option<TurnId>, data: &Value) -> Self {
        Self {
            turn,
            outcome: data
                .get("outcome")
                .and_then(|o| serde_json::from_value(o.clone()).ok()),
            ending: data.get("ending").cloned(),
            usage: data.get("usage").cloned(),
        }
    }

    /// Its ending, read.
    fn ending(&self) -> Option<TurnEndingSummary> {
        self.ending
            .as_ref()
            .and_then(|e| serde_json::from_value(e.clone()).ok())
    }

    /// Its exit code by the table.
    #[must_use]
    pub(crate) fn code(&self) -> u8 {
        self.outcome.map_or(COMPLETED, |outcome| {
            turn_code(outcome, self.ending().as_ref())
        })
    }

    /// Its ending's words, when it has any.
    #[must_use]
    pub(crate) fn detail(&self) -> Option<String> {
        self.ending().map(|ending| ending.detail)
    }

    /// Its end in the two lines every client shows: the outcome and why, then
    /// what it used; nothing where no turn ran.
    #[must_use]
    pub(crate) fn lines(&self) -> Vec<String> {
        let usage: Option<oath_protocol::dto::TurnUsageSummary> = self
            .usage
            .as_ref()
            .and_then(|usage| serde_json::from_value(usage.clone()).ok());
        self.outcome.map_or_else(Vec::new, |outcome| {
            oath_tui::render::turn_end_lines(outcome, self.ending().as_ref(), usage.as_ref())
        })
    }
}

/// What a turn through a daemon is asked for.
pub(crate) struct Watch {
    /// The daemon.
    pub(crate) endpoint: Endpoint,
    /// The session.
    pub(crate) session: SessionId,
    /// The request that runs the turn: a prompt, a resume or an answer.
    pub(crate) request: Request,
    /// How it is reported.
    pub(crate) output: TurnOutput,
    /// Whether to return once the prompt is recorded.
    pub(crate) detach: bool,
    /// Whether the request lets the session's current turn go on, as an
    /// answer to the question it waits on does, so that turn is the one
    /// followed: it resumes under its own identity, with no `turn.started`.
    pub(crate) continues: bool,
}

/// What a person's frames, and the catch-up after an answer, say so far.
#[derive(Default)]
struct Following {
    /// The root agent, whose turns these are.
    root: Option<oath_core::ids::AgentId>,
    /// Turns not this command's: the one running as it attached, and each
    /// one already followed to its end.
    passed: std::collections::HashSet<TurnId>,
    /// The turn followed now.
    turn: Option<TurnId>,
    /// Its end, once seen.
    ended: Option<Ended>,
    /// Its latest wait not yet told, `turn.waiting`'s body: a waiting turn
    /// is not ended, and the same turn goes on once its wait is over.
    waiting: Option<Value>,
    /// The last durable frame taken, so none is taken twice.
    through: u64,
    /// The position attached at.
    attached_at: Option<EventCursor>,
}

impl Following {
    /// Take `frame`: show it, and follow the turn it starts or ends.
    /// Returns whether it was the prompt's own message recorded.
    fn take(&mut self, frame: &EventFrame, session: SessionId, json: bool) -> bool {
        if frame.session_id != Some(session) {
            return false;
        }
        // A delta, and every transient frame, is not the turn's record.
        let Some(seq) = frame.cursor.and_then(EventCursor::to_global_seq) else {
            return false;
        };
        if seq.get() <= self.through {
            return false;
        }
        self.through = seq.get();
        if json {
            record(&frame_record(frame));
        } else if let Some(line) = shown(frame) {
            println!("{line}");
        }
        let root = self
            .root
            .is_none_or(|root| frame.agent_id.is_none_or(|a| a == root));
        let turn = turn_of(frame);
        match frame.event.as_str() {
            "session.user_message.received" => return true,
            "turn.started" if root && self.turn.is_none() => {
                if let Some(turn) = turn
                    && !self.passed.contains(&turn)
                {
                    self.turn = Some(turn);
                }
            }
            "turn.waiting" if turn.is_some() && turn == self.turn => {
                self.waiting = Some(frame.data.clone());
            }
            "turn.completed" if turn.is_some() && turn == self.turn => {
                self.ended = Some(Ended::of(turn, &frame.data));
            }
            _ => {}
        }
        false
    }
}

/// The turn a frame is of: its own field, or for the turn's own events,
/// which carry it in their body, the body's.
fn turn_of(frame: &EventFrame) -> Option<TurnId> {
    frame.turn_id.or_else(|| {
        frame
            .data
            .get("turn_id")
            .and_then(|t| serde_json::from_value(t.clone()).ok())
    })
}

/// Whether a `turn.waiting` body is a wait on its person: an approval, a
/// question, a sign-in or a pause, and not a process, a child or a remote
/// task.
fn waits_on_person(waiting: &Value) -> bool {
    let some = |key: &str| waiting.get(key).is_some_and(|v| !v.is_null());
    waiting
        .get("approval_ids")
        .and_then(Value::as_array)
        .is_some_and(|ids| !ids.is_empty())
        || some("question_id")
        || some("integration_id")
        || waiting.get("paused").and_then(Value::as_bool) == Some(true)
}

/// Run `watch`'s request through its daemon and follow the turn it starts
/// to its end, as the module says.
///
/// # Errors
///
/// [`CliError::Ended`] with the table's code for a turn that did not
/// complete, and the client's error for a request refused or a connection
/// lost.
pub(crate) async fn watch(watch: Watch) -> Result<(), CliError> {
    let json = watch.output.json;
    let session = watch.session;
    let (client, mut events) =
        Client::connect(&watch.endpoint, "oath session prompt", Vec::new()).await?;
    let client = Arc::new(client);
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: session,
            cursor: None,
        }))
        .await?;
    let Response::SessionAttach(attached) = attached else {
        return Err(CliError::UnexpectedResponse {
            method: "session.attach",
        });
    };
    let mut following = Following {
        root: root_of(&attached.snapshot),
        attached_at: Some(attached.snapshot.cursor),
        through: attached
            .snapshot
            .cursor
            .to_global_seq()
            .map_or(0, oath_core::event::GlobalSeq::get),
        ..Following::default()
    };
    following
        .passed
        .extend(attached.snapshot.current_turn_id.iter().copied());
    if watch.continues {
        following.turn = attached.snapshot.current_turn_id;
    }

    // Made before the request is sent, so an interrupt at any moment after
    // is kept for the loop to take, never lost between two of its waits.
    let mut interrupts = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| CliError::DaemonStart(format!("could not watch for Ctrl-C: {e}")))?;
    let asking = Arc::clone(&client);
    let request = watch.request;
    let mut answer = tokio::spawn(async move { asking.call(request).await });
    let mut answered = false;
    // Whether the person has interrupted, and the turn last cancelled for it.
    let mut interrupted = false;
    let mut cancelled: Option<TurnId> = None;
    loop {
        if events.missed() > 0 {
            // The live stream dropped frames: the ledger has them.
            catch_up(&watch.endpoint, session, &mut following, json).await?;
        }
        if let Some(ended) = following.ended.clone() {
            let code = ended.code();
            return end(session, &ended, json, code);
        }
        // A turn the request started after the cancel was sent, the prompt
        // still on its way, is cancelled too: the daemon's cancel ends only
        // the turns running or waiting as it arrives.
        if interrupted && following.turn.is_some() && cancelled != following.turn {
            cancelled = following.turn;
            cancel(&client, session).await?;
        }
        if let Some(waiting) = following.waiting.take()
            && waits_on_person(&waiting)
            && !interrupted
        {
            // Told once for each wait; with `--no-wait` the command ends on
            // it, the turn left waiting.
            let waits = waiting_on(&watch.endpoint, session).await?;
            tell_waiting(session, &waits, json);
            if watch.output.no_wait {
                let ended = Ended {
                    turn: following.turn,
                    outcome: Some(TurnOutcome::Waiting),
                    ending: None,
                    usage: None,
                };
                return end(session, &ended, json, WAITING);
            }
        }
        tokio::select! {
            frame = events.next() => match frame {
                Some(frame) => {
                    let recorded = following.take(&frame, session, json);
                    if recorded && watch.detach {
                        let cursor = frame.cursor.map(|c| c.to_string()).unwrap_or_default();
                        if json {
                            record(&json!({ "type": "recorded", "session": session, "cursor": cursor }));
                        } else {
                            println!("recorded at {cursor}; the turn runs in the daemon");
                        }
                        return Ok(());
                    }
                }
                None => {
                    return Err(CliError::DaemonStart(format!(
                        "the connection to the daemon closed before the turn ended; the turn is \
                         the daemon's, and `oath session show {session}` says how it ended"
                    )));
                }
            },
            _ = interrupts.recv() => {
                if interrupted {
                    std::process::exit(i32::from(INTERRUPTED));
                }
                interrupted = true;
                eprintln!("{CANCELLING}");
                cancelled = following.turn;
                cancel(&client, session).await?;
            }
            replied = &mut answer, if !answered => {
                answered = true;
                match replied {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => return Err(error.into()),
                    Err(joined) => {
                        return Err(CliError::DaemonStart(format!("the request was lost: {joined}")));
                    }
                }
                // The turn stopped running before the daemon answered, so
                // the ledger holds everything it did; a frame the live
                // stream had not yet delivered is replayed.
                let stopped = |f: &Following| f.ended.is_some() || f.waiting.is_some();
                if !stopped(&following) {
                    let _ = tokio::time::timeout(AFTER_ANSWER, async {
                        while !stopped(&following) {
                            match events.next().await {
                                Some(frame) => {
                                    following.take(&frame, session, json);
                                }
                                None => break,
                            }
                        }
                    })
                    .await;
                }
                if !stopped(&following) {
                    catch_up(&watch.endpoint, session, &mut following, json).await?;
                }
                if following.turn.is_none() {
                    // Nothing this request asked for ran: a resume with no
                    // turn waiting.
                    if json {
                        record(&result_record(session, &Ended::default(), COMPLETED));
                    } else {
                        println!("no turn ran");
                    }
                    return Ok(());
                }
            }
        }
    }
}

/// Ask the daemon to cancel `session`'s turn, for a person's Ctrl-C.
async fn cancel(client: &Client, session: SessionId) -> Result<(), CliError> {
    client
        .call(Request::SessionCancel(SessionCancelParams {
            session_id: session,
            reason: Some("the person interrupted `oath session prompt`".to_owned()),
            turn_id: None,
            message: None,
        }))
        .await?;
    Ok(())
}

/// What `oath session answer` asks of a daemon.
pub(crate) struct Answering {
    /// The daemon.
    pub(crate) endpoint: Endpoint,
    /// The session.
    pub(crate) session: SessionId,
    /// The question answered.
    pub(crate) question: oath_core::ids::PersonQuestionId,
    /// The person's words; none where they would rather not say.
    pub(crate) answer: Option<String>,
    /// The files they gave with them.
    pub(crate) attachments: Vec<oath_protocol::command::PromptAttachment>,
    /// How the turn is reported.
    pub(crate) output: TurnOutput,
}

/// Answer a session's question through its daemon, and follow the turn the
/// answer lets go on to its end and exit by the table, as [`watch`] does a
/// prompt's. The question is checked to be the session's own, from its
/// snapshot, so an answer never reaches another session. A paused session's
/// turn goes on only once its person resumes it: under `--no-wait` the command
/// ends at once with `6`, and otherwise it waits for that resume, from
/// anywhere.
///
/// # Errors
///
/// [`CliError::NotFound`] for a question the session is not waiting on,
/// and as [`watch`].
pub(crate) async fn answer(answering: Answering) -> Result<(), CliError> {
    let Answering {
        endpoint,
        session,
        question,
        answer,
        attachments,
        output,
    } = answering;
    let waits = waiting_on(&endpoint, session).await?;
    if !waits
        .snapshot
        .pending_questions
        .iter()
        .any(|q| q.question_id == question)
    {
        return Err(CliError::NotFound {
            entity: "pending question of this session",
            id: question.to_string(),
        });
    }
    let request = match answer {
        Some(answer) => Request::QuestionAnswer(oath_protocol::command::QuestionAnswerParams {
            question_id: question,
            answer,
            attachments,
        }),
        None => Request::QuestionDecline(oath_protocol::command::QuestionDeclineParams {
            question_id: question,
        }),
    };
    if waits.snapshot.session.status == oath_protocol::dto::SessionState::Paused {
        if output.no_wait {
            let (client, _events) =
                Client::connect(&endpoint, "oath session answer", Vec::new()).await?;
            let answered = client.call(request).await;
            client.close().await;
            answered?;
            return answered_while_paused(session, output);
        }
        eprintln!(
            "oath: the session is paused: its turn goes on once you run `oath session resume \
             {session}`"
        );
    }
    watch(Watch {
        endpoint,
        session,
        request,
        output,
        detach: false,
        continues: true,
    })
    .await
}

/// The end of a command whose answer was recorded for a paused session:
/// the turn waits on the pause, `6` under `--no-wait` and `0` otherwise,
/// as a turn that comes to wait ends a command in process.
///
/// # Errors
///
/// [`CliError::Ended`] with `6` under `--no-wait`.
pub(crate) fn answered_while_paused(
    session: SessionId,
    output: TurnOutput,
) -> Result<(), CliError> {
    let code = if output.no_wait { WAITING } else { COMPLETED };
    let how = format!("run `oath session resume {session}` to let its turn go on");
    if output.json {
        record(&json!({
            "type": "waiting",
            "session": session,
            "approvals": [],
            "questions": [],
            "sign_ins": [],
            "paused": true,
        }));
        let ended = Ended {
            outcome: Some(TurnOutcome::Waiting),
            ..Ended::default()
        };
        record(&result_record(session, &ended, code));
        eprintln!("oath: answered; the session is paused: {how}");
    } else {
        println!("answered; the session is paused");
        println!("{how}");
    }
    if code == COMPLETED {
        return Ok(());
    }
    Err(CliError::Ended {
        code,
        message: format!("the session is paused, its turn waiting: {how}"),
    })
}

/// The command's end: the result record or the person's lines, and the
/// table's code for anything but a completed turn.
fn end(session: SessionId, ended: &Ended, json: bool, code: u8) -> Result<(), CliError> {
    // The turn's end was shown as its frame was, in the two lines every
    // client shows; a wait the command ends on is told here.
    if json {
        record(&result_record(session, ended, code));
    } else if code == WAITING {
        for line in ended.lines() {
            println!("{line}");
        }
    }
    if let Some(detail) = ended.detail() {
        eprintln!();
        eprintln!("{detail}");
    }
    if code == COMPLETED {
        return Ok(());
    }
    Err(CliError::Ended {
        code,
        message: match code {
            WAITING => format!(
                "the turn waits on you, kept: answer it from anywhere and it goes on, or run \
                 `oath session resume {session}` once it is answered"
            ),
            _ => format!(
                "the turn ended {} rather than completing (exit {code}: {})",
                ended
                    .outcome
                    .and_then(|o| serde_json::to_value(o).ok())
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".to_owned()),
                meaning(code)
            ),
        },
    })
}

/// Replay `session` from where `following` has taken frames to, on a
/// connection of its own, to its `session.caught_up`.
async fn catch_up(
    endpoint: &Endpoint,
    session: SessionId,
    following: &mut Following,
    json: bool,
) -> Result<(), CliError> {
    loop {
        let from = if following.through == 0 {
            following.attached_at.unwrap_or(EventCursor::BEGINNING)
        } else {
            EventCursor::from_global_seq(oath_core::event::GlobalSeq::new(following.through))
        };
        let (client, mut events) =
            Client::connect(endpoint, "oath session prompt", Vec::new()).await?;
        client
            .call(Request::SessionAttach(SessionAttachParams {
                session_id: session,
                cursor: Some(from),
            }))
            .await?;
        let caught = drain_to_caught_up(&mut events, session, following, json).await;
        let missed = events.missed();
        let _ = client
            .call(Request::SessionDetach(SessionDetachParams {
                session_id: session,
            }))
            .await;
        client.close().await;
        if caught && missed == 0 {
            return Ok(());
        }
        if !caught {
            return Err(CliError::DaemonStart(
                "the daemon closed the connection while replaying the session".to_owned(),
            ));
        }
        // Frames were dropped while replaying: from where it got to, again.
    }
}

/// Take `events`' frames until the replay says it is caught up; whether it
/// did.
async fn drain_to_caught_up(
    events: &mut EventStream,
    session: SessionId,
    following: &mut Following,
    json: bool,
) -> bool {
    while let Some(frame) = events.next().await {
        if frame.event == PublicEvent::SessionCaughtUp && frame.session_id == Some(session) {
            return true;
        }
        following.take(&frame, session, json);
    }
    false
}

fn root_of(snapshot: &SessionSnapshot) -> Option<oath_core::ids::AgentId> {
    snapshot
        .agents
        .iter()
        .find(|agent| agent.parent_agent_id.is_none())
        .map(|agent| agent.agent_id)
}

/// What a waiting session waits on, from a snapshot of its own.
struct Waits {
    snapshot: SessionSnapshot,
}

async fn waiting_on(endpoint: &Endpoint, session: SessionId) -> Result<Waits, CliError> {
    let (client, _events) = Client::connect(endpoint, "oath session prompt", Vec::new()).await?;
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: session,
            cursor: None,
        }))
        .await?;
    let _ = client
        .call(Request::SessionDetach(SessionDetachParams {
            session_id: session,
        }))
        .await;
    client.close().await;
    match attached {
        Response::SessionAttach(result) => Ok(Waits {
            snapshot: result.snapshot,
        }),
        _ => Err(CliError::UnexpectedResponse {
            method: "session.attach",
        }),
    }
}

/// What the turn waits on, and how each is answered: to standard output,
/// or under `--json` as a `waiting` record, the words to standard error.
fn tell_waiting(session: SessionId, waits: &Waits, json: bool) {
    let s = &waits.snapshot;
    if json {
        record(&json!({
            "type": "waiting",
            "session": session,
            "approvals": s.pending_approvals.iter().map(|p| p.approval_id).collect::<Vec<_>>(),
            "questions": s.pending_questions.iter().map(|q| q.question_id).collect::<Vec<_>>(),
            "memory_questions": s.pending_memory_questions.iter().map(|q| q.question_id).collect::<Vec<_>>(),
            "sign_ins": s.pending_sign_ins.iter().map(|p| p.integration.clone()).collect::<Vec<_>>(),
            "paused": s.session.status == oath_protocol::dto::SessionState::Paused,
        }));
    } else {
        for pending in &s.pending_approvals {
            crate::print_approval_question(pending);
        }
        for asked in &s.pending_questions {
            crate::print_question(asked);
        }
        for asked in &s.pending_memory_questions {
            println!("memory    {} where to remember it", asked.question_id);
        }
        for sign_in in &s.pending_sign_ins {
            println!("sign-in   integration {}", sign_in.integration);
        }
    }
    let mut how = Vec::new();
    if !s.pending_approvals.is_empty() {
        how.push("`oath approval resolve <approval>`".to_owned());
    }
    if !s.pending_questions.is_empty() {
        how.push(format!(
            "`oath session answer {session} <question> <answer>`"
        ));
    }
    if !s.pending_memory_questions.is_empty() {
        how.push("`oath memory answer <question>`".to_owned());
    }
    if !s.pending_sign_ins.is_empty() {
        how.push("`oath extension login <integration>`".to_owned());
    }
    if s.session.status == oath_protocol::dto::SessionState::Paused {
        how.push(format!("`oath session resume {session}`"));
    }
    eprintln!(
        "oath: the turn waits on you; answer with {}, and it goes on",
        how.join(" or ")
    );
}

/// `envelope` as a daemon would send it, where it is one a client is told.
fn frame_of(
    db: &oath_store::Database,
    envelope: &oath_core::event::EventEnvelope,
) -> Option<EventFrame> {
    let event = oath_protocol::public_name(&envelope.payload)?;
    let mut data = oath_protocol::event_envelope_body(envelope)?;
    if let Some(task) = envelope.task_id
        && let Ok(Some(whose)) = oath_runtime::inspect::program_of(db, task)
    {
        oath_protocol::join_program(
            &envelope.payload,
            &mut data,
            whose.program_task_id,
            &whose.program,
            &whose.objective,
        );
    }
    Some(EventFrame {
        protocol: oath_protocol::ProtocolVersion::CURRENT.major,
        cursor: Some(EventCursor::from_global_seq(envelope.global_seq)),
        event,
        session_id: envelope.session_id,
        turn_id: envelope.turn_id,
        agent_id: envelope.agent_id,
        recorded_at: Some(envelope.recorded_at),
        data,
    })
}

/// The frames of a turn this process runs, written under `--json` as each is
/// recorded, as a daemon's are: a program that reads them sees the turn as it
/// goes. What was not written by the turn's end is written then
/// ([`Telling::rest`]), so none is lost and none told twice.
#[derive(Default)]
pub(crate) struct Telling {
    /// The store they are read from and the session whose turn it is, where
    /// `--json` asks for them.
    json: Option<(Arc<oath_store::Database>, SessionId)>,
    /// The turn, once it began or went on.
    turn: Option<TurnId>,
    /// The last frame written.
    told: Option<EventCursor>,
}

impl Telling {
    /// What writes them under `--json`.
    pub(crate) fn json(db: Arc<oath_store::Database>, session: SessionId) -> Self {
        Self {
            json: Some((db, session)),
            ..Self::default()
        }
    }

    /// Say `lines` to the person at the terminal: on standard output, but where
    /// that holds JSON lines and nothing else.
    pub(crate) fn say(&self, lines: &[String]) {
        for line in lines {
            if self.json.is_some() {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }
    }

    /// Write `event`, one this host has just recorded, where it is the turn's.
    pub(crate) fn hear(&mut self, event: &oath_core::event::EventEnvelope) {
        use oath_core::event::DomainEvent;
        let Some((db, session)) = &self.json else {
            return;
        };
        if event.session_id != Some(*session) {
            return;
        }
        let Some(turn) = self.turn else {
            // The turn is its session's own agent's. A worker's may begin, or go
            // on, before it, where that one waits for the worker. What came
            // before, a prompt or what a turn gone on with did, is read from
            // the store.
            let root = db
                .reader()
                .ok()
                .and_then(|reader| oath_store::repository::session::get(&reader, *session).ok()?)
                .and_then(|session| session.root_agent_id);
            if root.is_none() || event.agent_id != root {
                return;
            }
            self.turn = match &event.payload {
                DomainEvent::TurnStarted(started) => Some(started.turn_id),
                DomainEvent::TurnResumed(resumed) => Some(resumed.turn_id),
                _ => None,
            };
            self.catch_up();
            return;
        };
        let Some(frame) = frame_of(db, event) else {
            return;
        };
        if turn_of(&frame) == Some(turn) || frame.event == PublicEvent::SandboxCoverChanged {
            self.write(&frame);
        }
    }

    /// Write what the store holds of the turn and was not written: after more
    /// was recorded at once than could be heard.
    pub(crate) fn catch_up(&mut self) {
        let (Some(turn), Some((db, session))) = (self.turn, &self.json) else {
            return;
        };
        match turn_of_store(db, *session, turn) {
            Ok((frames, _)) => {
                for frame in &frames {
                    self.write(frame);
                }
            }
            Err(error) => tracing::warn!(%error, "the turn's events could not be read"),
        }
    }

    /// Write those of `frames`, the whole turn's, that were not.
    pub(crate) fn rest(&mut self, frames: &[EventFrame]) {
        for frame in frames {
            self.write(frame);
        }
    }

    fn write(&mut self, frame: &EventFrame) {
        let later = match (self.told, frame.cursor) {
            (Some(told), Some(at)) => told.is_before(at),
            _ => true,
        };
        if later {
            record(&frame_record(frame));
            self.told = frame.cursor;
        }
    }
}

/// A turn this process ran, from its store: its frames, as a daemon would
/// have sent them, and how it ended.
///
/// # Errors
///
/// When the store cannot be read.
pub(crate) fn turn_of_store(
    db: &Arc<oath_store::Database>,
    session: SessionId,
    turn: TurnId,
) -> Result<(Vec<EventFrame>, Ended), CliError> {
    use oath_store::EventStore as _;
    let events = oath_store::SqliteEventStore::new(
        Arc::clone(db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let read = events
        .read(&oath_store::EventQuery {
            session_id: Some(session),
            ..oath_store::EventQuery::default()
        })
        .map_err(CliError::Store)?;
    // What the turn answers, which was said before it began and is of no turn.
    let answers = read.iter().find_map(|envelope| match &envelope.payload {
        oath_core::event::DomainEvent::TurnStarted(started) if started.turn_id == turn => {
            Some(started.trigger_event_id)
        }
        _ => None,
    });
    let mut frames = Vec::new();
    let mut begun = false;
    let mut ended = Ended {
        turn: Some(turn),
        ..Ended::default()
    };
    for envelope in &read {
        let Some(frame) = frame_of(db, envelope) else {
            continue;
        };
        // What changed under a running process is of no turn, and told with
        // the one it happened in.
        let meanwhile = begun && ended.outcome.is_none();
        if answers == Some(envelope.id) && frame.event == PublicEvent::UserMessageReceived {
            frames.push(frame);
            continue;
        }
        if turn_of(&frame) != Some(turn)
            && !(meanwhile && frame.event == PublicEvent::SandboxCoverChanged)
        {
            continue;
        }
        begun = true;
        if frame.event == PublicEvent::TurnCompleted {
            ended = Ended::of(Some(turn), &frame.data);
        }
        frames.push(frame);
    }
    Ok((frames, ended))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed_with(classes: &[ProviderErrorClass]) -> u8 {
        let ending = TurnEndingSummary {
            bound: None,
            detail: "it failed".to_owned(),
            attempts: classes
                .iter()
                .map(|class| oath_protocol::dto::TurnAttemptSummary {
                    deployment: "box".to_owned(),
                    endpoint_host: None,
                    error_class: *class,
                    message: None,
                })
                .collect(),
            host_last_alive_at: None,
        };
        turn_code(TurnOutcome::Failed, Some(&ending))
    }

    // Each class of ending has its code, a rate or a plan's limit its own, a
    // refused credential ranking first since only its person can fix it.
    #[test]
    fn each_ending_has_its_exit_code_and_a_rate_limit_its_own() {
        for (outcome, code) in [
            (TurnOutcome::TurnComplete, 0),
            (TurnOutcome::TaskComplete, 0),
            (TurnOutcome::Waiting, 6),
            (TurnOutcome::PolicyBlocked, 5),
            (TurnOutcome::BudgetExhausted, 9),
            (TurnOutcome::Refused, 10),
            (TurnOutcome::Cancelled, 130),
            (TurnOutcome::Interrupted, 130),
            (TurnOutcome::Failed, 7),
        ] {
            assert_eq!(turn_code(outcome, None), code, "{outcome:?}");
        }
        assert_eq!(failed_with(&[ProviderErrorClass::Network]), 7);
        assert_eq!(failed_with(&[ProviderErrorClass::RateLimit]), 8);
        assert_eq!(failed_with(&[ProviderErrorClass::UsageLimit]), 8);
        assert_eq!(failed_with(&[ProviderErrorClass::Authentication]), 4);
        assert_eq!(failed_with(&[ProviderErrorClass::Authorization]), 4);
        assert_eq!(
            failed_with(&[
                ProviderErrorClass::RateLimit,
                ProviderErrorClass::Authentication
            ]),
            4
        );
        assert_eq!(
            failed_with(&[ProviderErrorClass::Network, ProviderErrorClass::RateLimit]),
            8
        );
        assert_eq!(failed_with(&[ProviderErrorClass::NotFound]), 7);
    }

    // A command that stops before its turn takes its code from why: a usage
    // error, a configuration refused, a credential.
    #[test]
    fn a_command_that_stops_before_its_turn_takes_its_code_from_why() {
        assert_eq!(error_code(&CliError::Usage("x".into())), 2);
        assert_eq!(error_code(&CliError::NoModel("x".into())), 3);
        assert_eq!(error_code(&CliError::ModelRequired("x".into())), 3);
        assert_eq!(
            error_code(&CliError::Runtime(
                oath_runtime::RuntimeError::Configuration("x".into())
            )),
            3
        );
        assert_eq!(error_code(&CliError::DaemonConfiguration("x".into())), 3);
        assert_eq!(error_code(&CliError::DaemonStart("x".into())), 1);
        assert_eq!(error_code(&CliError::Account("x".into())), 4);
        assert_eq!(
            error_code(&CliError::Ended {
                code: 9,
                message: String::new()
            }),
            9
        );
        assert_eq!(error_code(&CliError::NoDataDirectory), 1);
        assert_eq!(error_code(&CliError::Backup("x".into())), 1);
    }

    // The table is closed, each code once, and its words are the ones the guide
    // shows.
    #[test]
    fn the_exit_codes_are_one_closed_table() {
        let codes: Vec<u8> = EXIT_CODES.iter().map(|(code, _)| *code).collect();
        assert_eq!(codes, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 130, 141]);
        let guide = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guide/headless.md"),
        )
        .expect("guide/headless.md");
        for (code, words) in EXIT_CODES {
            assert!(
                guide.contains(&format!("| `{code}` | {words} |")),
                "guide/headless.md's table lacks `{code}`: {words}"
            );
        }
    }

    // A prompt on standard input is bounded at 1 MiB, must be text, and an
    // empty one sends nothing.
    #[test]
    fn a_prompt_on_standard_input_is_bounded_text_and_never_empty() {
        assert_eq!(
            read_prompt("look at this\n".as_bytes()).unwrap(),
            "look at this\n"
        );
        let at_bound = "a".repeat(STDIN_PROMPT_BYTES);
        assert_eq!(
            read_prompt(at_bound.as_bytes()).unwrap().len(),
            STDIN_PROMPT_BYTES
        );
        let past = "a".repeat(STDIN_PROMPT_BYTES + 1);
        assert!(matches!(
            read_prompt(past.as_bytes()),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            read_prompt(&b"\xff\xfe"[..]),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            read_prompt(" \n\t".as_bytes()),
            Err(CliError::Usage(_))
        ));
        // Never read past the bound, however much is there.
        let mut endless = Counted {
            left: STDIN_PROMPT_BYTES * 4,
            read: 0,
        };
        assert!(read_prompt(&mut endless).is_err());
        assert!(endless.read <= STDIN_PROMPT_BYTES + 1, "{}", endless.read);
    }

    /// A reader of `left` bytes that counts what it gave.
    struct Counted {
        left: usize,
        read: usize,
    }

    impl std::io::Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.left);
            buf[..n].fill(b'a');
            self.left -= n;
            self.read += n;
            Ok(n)
        }
    }

    fn frame(
        event: &str,
        seq: u64,
        session: SessionId,
        agent: Option<oath_core::ids::AgentId>,
        data: Value,
    ) -> EventFrame {
        EventFrame {
            protocol: 1,
            cursor: Some(EventCursor::from_global_seq(
                oath_core::event::GlobalSeq::new(seq),
            )),
            event: serde_json::from_value(json!(event)).unwrap(),
            session_id: Some(session),
            turn_id: None,
            agent_id: agent,
            recorded_at: None,
            data,
        }
    }

    // A command follows its own session's root turn, each durable frame once:
    // another session's frames, a child's turn, a turn running as it attached
    // and a frame already taken move nothing; a wait is noted and is no end;
    // the followed turn's end ends it.
    #[test]
    fn a_command_follows_its_sessions_root_turn_taking_each_frame_once() {
        let session = SessionId::generate();
        let other = SessionId::generate();
        let root = oath_core::ids::AgentId::generate();
        let child = oath_core::ids::AgentId::generate();
        let running = TurnId::generate();
        let ours = TurnId::generate();
        let mut following = Following {
            root: Some(root),
            through: 10,
            ..Following::default()
        };
        following.passed.insert(running);
        let started = |turn: TurnId| json!({ "turn_id": turn });
        // Another session's, a child's and the running turn's starts.
        following.take(
            &frame("turn.started", 11, other, Some(root), started(ours)),
            session,
            true,
        );
        following.take(
            &frame(
                "turn.started",
                12,
                session,
                Some(child),
                started(TurnId::generate()),
            ),
            session,
            true,
        );
        following.take(
            &frame("turn.started", 13, session, Some(root), started(running)),
            session,
            true,
        );
        assert_eq!(following.turn, None);
        // Ours, then a frame already taken.
        following.take(
            &frame("turn.started", 14, session, Some(root), started(ours)),
            session,
            true,
        );
        assert_eq!(following.turn, Some(ours));
        following.take(
            &frame(
                "turn.completed",
                14,
                session,
                Some(root),
                json!({ "turn_id": ours, "outcome": "FAILED" }),
            ),
            session,
            true,
        );
        assert_eq!(
            following.ended, None,
            "a position already taken is taken once"
        );
        following.take(
            &frame(
                "turn.waiting",
                15,
                session,
                Some(root),
                json!({ "turn_id": ours, "approval_ids": ["a"] }),
            ),
            session,
            true,
        );
        assert!(following.waiting.is_some());
        assert_eq!(following.ended, None, "a wait is no end");
        following.take(
            &frame(
                "turn.completed",
                16,
                session,
                Some(root),
                json!({ "turn_id": ours, "outcome": "TURN_COMPLETE" }),
            ),
            session,
            true,
        );
        assert_eq!(
            following.ended.as_ref().and_then(|e| e.outcome),
            Some(TurnOutcome::TurnComplete)
        );
        assert!(following.take(
            &frame(
                "session.user_message.received",
                17,
                session,
                None,
                json!({})
            ),
            session,
            true
        ));
    }

    // An approval, a question, a sign-in and a pause are a person's to answer;
    // a process, a child and a remote task are not.
    #[test]
    fn a_wait_on_an_answer_is_a_persons_and_on_a_process_is_not() {
        for person in [
            json!({ "approval_ids": ["a"] }),
            json!({ "approval_ids": [], "question_id": "q" }),
            json!({ "approval_ids": [], "integration_id": "i" }),
            json!({ "approval_ids": [], "paused": true }),
        ] {
            assert!(waits_on_person(&person), "{person}");
        }
        for nobody in [
            json!({ "approval_ids": [], "process_ids": ["p"] }),
            json!({ "approval_ids": [], "agent_ids": ["c"], "question_id": null }),
            json!({ "approval_ids": [], "remote_task_ids": ["r"], "paused": false }),
        ] {
            assert!(!waits_on_person(&nobody), "{nobody}");
        }
    }
}
