//! The basic shell: attach, watch, prompt, leave.
//!
//! Roadmap for a "basic TUI shell" Phase A says not to begin with a
//! sophisticated one. What is not optional is the behaviour criterion checks:
//! closing this and reopening it leaves the session exactly where it was, and
//! the second run picks up the history the first one missed.
//!
//! The shell is generic over its input and its renderer so that behaviour can be
//! tested without a terminal. A test drives it with a byte slice and reads back
//! what it drew; a person drives it with stdin.
//!
//! A call waiting for its person to sign in to a remote MCP server is shown
//! with the snapshot and as its turn waits, and the person answers it with a
//! command rather than a prompt: `:signin [integration]` asks the host to start
//! the sign-in and prints what consent shows and the address to open, which the
//! person opens in their browser, the shell opening nothing; `:decline
//! [integration]` declines it for this session. Without an integration each
//! names the one the session last showed waiting.
//!
//! A project instruction file an agent of this host may have changed is
//! shown with the snapshot, and the person accepts it with a command. One file
//! at a time, named, at the digest of content the person was shown, with its
//! difference from the version last accepted: `:show <path>` prints its content
//! as the host read it, revealed, its hidden characters named, and that
//! difference, and `:accept <path>` then accepts it at the digest `:show`
//! printed, and at no other; the host refuses one whose content is not that
//! digest now. A file this shell has not shown is not accepted from it.
//!
//! An MCP prompt is the person's to invoke, offered as a command:
//! `/mcp.<integration>.<prompt> [name=value ...] [-- words]` sends the
//! invocation with their words, which the host gets before it records the
//! message, and `:prompts` lists the prompts the host's integrations offer.
//!
//! Undo is the person's, and the host's to judge: `:undo` prints the plan of
//! undoing the session's latest turn no restore undid, `:undo <turn>` and `:undo
//! before <turn>` another's, named by its identity or its position (`#12`),
//! `:undo list` the session's history as undo sees it, and `:redo` the plan of
//! redoing the latest undo this session continues; `:restore` makes the plan the
//! shell last printed, at its digest, and a plan it has not printed not at all,
//! as `:accept` accepts only what `:show` printed. After a restore the shell
//! attaches to the session the conversation continues in, the fork after an undo
//! and the original after a redo, and says so, its replay that session's
//! history, the undone turns gone from it. As a turn's span ends having changed
//! paths it says how many, and `:undo`; as one begins with its restore point
//! partial or holding nothing, or leaving out a directory the shell has not
//! named in this run, it says so, with the `[undo]` line that would change it.
//! `:publish <change set>` publishes the person's change set, saying when it
//! waited for its folder. Every path and line it prints is revealed.
//!
//! A task a daemon did not continue by itself after its host's stop or
//! death is shown with the snapshot and as its hold arrives, saying why, and
//! `:resume` continues it, as `oath session resume` does.

use std::sync::Arc;

use std::collections::HashSet;

use oath_core::ids::{ChangeSetId, ExtensionId, SessionId};
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionDetachParams, SessionPromptParams,
    SessionResumeParams, SessionUndoParams, SessionUndoResult,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{LeftOutDirectory, RestorePointListing, UndoTarget};
use oath_protocol::envelope::EventFrame;
use tokio::io::AsyncBufReadExt;

use crate::render::Renderer;

/// Why the shell stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ShellError {
    /// The host could not be reached, or answered an error.
    #[error(transparent)]
    Client(#[from] ClientError),

    /// The input could not be read.
    #[error("reading input: {0}")]
    Input(#[from] std::io::Error),
}

/// What one shell session leaves behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellOutcome {
    /// The session the shell was attached to last, whose history
    /// [`Self::cursor`] is a position in: the one it was started on, or the
    /// one a restore continued the conversation.
    pub session_id: SessionId,
    /// The last durable position the shell saw.
    ///
    /// Handed back on the next attach, which is what turns a reopened client
    /// into a continuation rather than a fresh start.
    pub cursor: Option<EventCursor>,
    /// How many durable events were shown.
    pub events_seen: u64,
    /// How many prompts were sent.
    pub prompts_sent: u64,
    /// Whether the shell's view of history has a hole in it.
    ///
    /// Set when [`EventStream::missed`](oath_protocol::client::EventStream::missed)
    /// reports a dropped frame. While it is set, [`Self::cursor`] deliberately
    /// stops advancing, so the position handed back on the next attach is still
    /// *before* the gap replay can close it.
    pub incomplete: bool,
    /// The position just before the latest prompt of [`Self::session_id`]
    /// the shell saw: where a later recap replays from, so it reads the
    /// last exchange rather than the whole history. Kept as [`Self::cursor`]
    /// is, beside the client.
    pub recap_from: Option<EventCursor>,
}

/// How many lines a recap of the last exchange shows.
///
/// **Provisional**: twenty lines show a prompt and the start of a long answer
/// on one screen, leaving the rest of it for the person to scroll to with
/// `--from-start`.
pub const RECAP_LINES: usize = 20;

/// The presentation client.
#[derive(Debug)]
pub struct Shell {
    client: Arc<Client>,
    session_id: SessionId,
    /// A prompt to send as the shell attaches, as if typed: the first
    /// prompt of a session made by it.
    first_prompt: Option<String>,
    /// Whether the shell recaps the session's last exchange from what it
    /// replays rather than showing the replay.
    recap: bool,
}

impl Shell {
    /// A shell over an established connection.
    #[must_use]
    pub const fn new(client: Arc<Client>, session_id: SessionId) -> Self {
        Self {
            client,
            session_id,
            first_prompt: None,
            recap: false,
        }
    }

    /// The same shell, sending `prompt` as it attaches, as if the person
    /// typed it: a session's first prompt, which made it.
    #[must_use]
    pub fn with_first_prompt(mut self, prompt: String) -> Self {
        self.first_prompt = Some(prompt);
        self
    }

    /// The same shell, opening the session with a recap: what it replays
    /// before it is caught up is not shown, but the last exchange in it,
    /// the latest prompt and the answers its root agent gave, bounded to
    /// [`RECAP_LINES`].
    #[must_use]
    pub const fn recapping(mut self) -> Self {
        self.recap = true;
        self
    }

    /// Attach, then render events and send what is typed until input ends.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::Client`] if the attach fails. A failed *prompt* is
    /// shown and the shell continues: one refused command is not a reason to
    /// throw away a person's session.
    pub async fn run<I, R>(
        &self,
        mut events: EventStream,
        input: I,
        renderer: &mut R,
        resume_from: Option<EventCursor>,
    ) -> Result<ShellOutcome, ShellError>
    where
        I: tokio::io::AsyncRead + Unpin + Send,
        R: Renderer,
    {
        let attached = self
            .client
            .call(Request::SessionAttach(SessionAttachParams {
                session_id: self.session_id,
                cursor: resume_from,
            }))
            .await?;
        // The session the shell is attached to: the one it was started on,
        // until a restore continues the conversation in another.
        let mut session_id = self.session_id;
        let mut outcome = ShellOutcome {
            session_id,
            cursor: resume_from,
            events_seen: 0,
            prompts_sent: 0,
            incomplete: false,
            recap_from: None,
        };
        // A recap's frames, held until the replay is caught up, and the root
        // agent whose answers it shows.
        let mut recapping = self.recap.then(Vec::<EventFrame>::new);
        let mut root_agent = None;
        // The integration whose sign-in the session last showed waiting,
        // which `:signin` and `:decline` name when the person names none.
        let mut waiting_sign_in: Option<ExtensionId> = None;
        // The folder whose instruction files `:show` and `:accept` name, and
        // each file `:show` printed, at the digest of what it printed: what
        // `:accept` accepts, and all it accepts.
        let mut folder: Option<String> = None;
        let mut shown_digests: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        if let Response::SessionAttach(result) = attached {
            folder.clone_from(&result.snapshot.session.workspace);
            root_agent = result
                .snapshot
                .agents
                .iter()
                .find(|agent| agent.parent_agent_id.is_none())
                .map(|agent| agent.agent_id);
            waiting_sign_in = result
                .snapshot
                .pending_sign_ins
                .first()
                .map(|pending| pending.integration_id);
            renderer.snapshot(&result.snapshot, result.replay_available);
            if !result.replay_available && resume_from.is_some() {
                // When replay was not satisfiable the client discards its
                // cached view and rebuilds from the snapshot. Saying so is the
                // difference between a gap and a decision.
                renderer.line("(history could not be replayed from the saved position)");
            }
            if !result.replay_available {
                // Nothing replayed, nothing to recap from: the line above
                // said why.
                recapping = None;
                // The client's saved position is no longer usable, so the
                // snapshot's is where this run continues from. When replay *was*
                // satisfiable the saved position stands, and the replayed frames
                // advance it.
                outcome.cursor = Some(result.snapshot.cursor);
            }
        }

        let mut lines = tokio::io::BufReader::new(input).lines();
        let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel::<Result<(), String>>(8);
        let (said_tx, mut said_rx) = tokio::sync::mpsc::channel::<Vec<String>>(8);
        // What `:show` printed: the lines, and the file and digest a person
        // was shown, when it showed content that is not yet accepted.
        let (shown_tx, mut shown_rx) =
            tokio::sync::mpsc::channel::<(Vec<String>, Option<(String, String)>)>(8);
        // What an undo command came.
        let (undo_tx, mut undo_rx) = tokio::sync::mpsc::channel::<UndoSaid>(8);
        // The plan the shell last printed, which `:restore` makes, and only
        // it: none until one is printed, none again once one is asked for
        // anew, made or the shell attaches elsewhere.
        let mut printed: Option<Printed> = None;
        let mut spans = Spans::default();
        // When a turn of the session last ended, as shown: its span's close
        // follows, and a plan asked before it is refused.
        let mut turn_ended: Option<tokio::time::Instant> = None;
        let mut input_open = true;
        // A prompt sent but not yet answered. Input ending does not end the
        // shell while one is outstanding: the person asked for something, and
        // the events it produces are what they asked to see.
        let mut awaiting = 0u64;
        // The prompt that made the session, sent as if typed.
        if let Some(prompt) = self.first_prompt.clone() {
            match send_prompt(&self.client, session_id, prompt, &sent_tx) {
                Ok(()) => {
                    outcome.prompts_sent += 1;
                    awaiting += 1;
                }
                Err(why) => renderer.line(&format!("(not sent: {why})")),
            }
        }

        loop {
            tokio::select! {
                // Events first: a shell that answered input before drawing what
                // already happened would show a stale session to type into.
                biased;

                frame = events.next() => match frame {
                    Some(frame) => {
                        let mine = frame.session_id.is_none_or(|id| id == session_id);
                        if mine && let Some(integration) = sign_in_waited_on(&frame) {
                            waiting_sign_in = Some(integration);
                        }
                        // The position advances only for *this* session's
                        // frames. A cursor is a position in the history of the
                        // session it came, so adopting one from another session
                        // and handing it back on the next attach would ask the
                        // host to resolve a number this session's history
                        // cannot explain. A frame the client dropped is a hole
                        // in this view. Checked *before* the cursor moves,
                        // because moving it past a hole is what makes the hole
                        // permanent: the host would then consider the newer
                        // position satisfiable and replay only after it, so the
                        // recovery `EventStream::missed` prescribes could never
                        // recover anything. Frames keep being shown; only the
                        // position stops, and the person is told once.
                        if !outcome.incomplete && events.missed() > 0 {
                            outcome.incomplete = true;
                            renderer.line(
                                "(this client fell behind and some events were dropped; \
                                 the position is held before the gap, so reattaching \
                                 replays what is missing)",
                            );
                        }
                        // Where a later recap replays from: just before
                        // the latest prompt seen.
                        if frame.cursor.is_some()
                            && frame.session_id == Some(session_id)
                            && frame.event.as_str() == "session.user_message.received"
                        {
                            outcome.recap_from = outcome.cursor.or(Some(EventCursor::BEGINNING));
                        }
                        // A recap's replay, held until it is caught up and
                        // then shown as its last exchange.
                        if mine && let Some(held) = recapping.as_mut() {
                            if frame.event.as_str() == "session.caught_up" {
                                for line in recap_lines(held, root_agent) {
                                    renderer.line(&line);
                                }
                                recapping = None;
                            } else if let Some(cursor) = frame.cursor
                                && frame.session_id == Some(session_id)
                            {
                                if !outcome.incomplete {
                                    outcome.cursor = Some(cursor);
                                }
                                outcome.events_seen += 1;
                                held.push(frame);
                                continue;
                            }
                        }
                        // A span's restore point, shown as the shell says it
                        // rather than as its line.
                        let span = if mine { spans.of(&frame) } else { None };
                        if mine && frame.event.as_str() == "turn.completed" {
                            turn_ended = Some(tokio::time::Instant::now());
                        }
                        if let Some(span) = &span
                            && span.left_out
                        {
                            let client = Arc::clone(&self.client);
                            let said = undo_tx.clone();
                            tokio::spawn(async move {
                                let directories = left_out(&client, session_id).await;
                                let _ = said.send(UndoSaid::LeftOut(directories)).await;
                            });
                        }
                        if let Some(cursor) = frame.cursor
                            && frame.session_id == Some(session_id)
                        {
                            // Kept, not compared: a client's only operations on a
                            // cursor are "keep the newest one I was given" and
                            // "give it back", and frames arrive in committed
                            // order, so the newest is the last.
                            if !outcome.incomplete {
                                outcome.cursor = Some(cursor);
                            }
                            outcome.events_seen += 1;
                            present(renderer, &frame, span.as_ref());
                            continue;
                        }
                        if mine {
                            // A frame may carry no session, and a client must
                            // not discard one that does not.
                            present(renderer, &frame, span.as_ref());
                        }
                    }
                    None => {
                        renderer.line("(the host closed the connection)");
                        break;
                    }
                },

                Some(said) = said_rx.recv() => {
                    for line in said {
                        renderer.line(&line);
                    }
                },

                Some(said) = undo_rx.recv() => match said {
                    UndoSaid::Planned { lines, plan } => {
                        for line in lines {
                            renderer.line(&line);
                        }
                        // The plan printed last is the one `:restore`
                        // makes, and none when the last asked for none.
                        printed = plan;
                    }
                    UndoSaid::Restored { lines, continues, redo } => {
                        for line in lines {
                            renderer.line(&line);
                        }
                        if let Some(continues) = continues
                            && continues != session_id
                        {
                            // The shell goes where the conversation continues,
                            // its replay that session's history, the undone
                            // turns gone from it; the session it leaves is let
                            // go of once it is attached.
                            match self
                                .client
                                .call(Request::SessionAttach(SessionAttachParams {
                                    session_id: continues,
                                    cursor: Some(EventCursor::BEGINNING),
                                }))
                                .await
                            {
                                Ok(Response::SessionAttach(result)) => {
                                    let _ = self
                                        .client
                                        .call(Request::SessionDetach(SessionDetachParams {
                                            session_id,
                                        }))
                                        .await;
                                    renderer.line(&attached_elsewhere(session_id, continues, redo));
                                    session_id = continues;
                                    outcome.session_id = continues;
                                    // A position in the history left.
                                    outcome.recap_from = None;
                                    folder.clone_from(&result.snapshot.session.workspace);
                                    waiting_sign_in = result
                                        .snapshot
                                        .pending_sign_ins
                                        .first()
                                        .map(|pending| pending.integration_id);
                                    renderer.snapshot(&result.snapshot, result.replay_available);
                                    outcome.cursor = Some(if result.replay_available {
                                        EventCursor::BEGINNING
                                    } else {
                                        result.snapshot.cursor
                                    });
                                }
                                Ok(_) => renderer.line("(the host answered something else)"),
                                Err(error) => renderer.line(&format!(
                                    "(the conversation continues in session {continues}, which \
                                     could not be attached: {error}; `oath session attach \
                                     {continues}` attaches to it)"
                                )),
                            }
                        }
                    }
                    UndoSaid::LeftOut(directories) => {
                        for directory in directories {
                            // Each named once in this run.
                            if spans.named.insert(directory.path.clone()) {
                                renderer.line(&crate::render::left_out_line(&directory));
                            }
                        }
                    }
                },

                Some((said, shown)) = shown_rx.recv() => {
                    for line in said {
                        renderer.line(&line);
                    }
                    if let Some((path, digest)) = shown {
                        shown_digests.insert(path, digest);
                    }
                },

                Some(result) = sent_rx.recv() => {
                    awaiting = awaiting.saturating_sub(1);
                    if let Err(message) = result {
                        renderer.line(&format!("(the prompt was refused: {message})"));
                    }
                    if !input_open && awaiting == 0 {
                        break;
                    }
                },

                line = lines.next_line(), if input_open => match line? {
                    Some(line) => {
                        let line = line.trim().to_owned();
                        if line.is_empty() {
                            continue;
                        }
                        if matches!(line.as_str(), ":quit" | ":q") {
                            break;
                        }
                        // A sign-in started or declined, never a prompt.
                        if let Some(act) = SignInAct::parse(&line) {
                            let integration = match act.integration {
                                Some(Ok(integration)) => Some(integration),
                                Some(Err(())) => {
                                    renderer.line(
                                        "(name the integration by the identity the session shows)",
                                    );
                                    continue;
                                }
                                None => waiting_sign_in,
                            };
                            let Some(integration) = integration else {
                                renderer.line("(no call of this session waits for a sign-in)");
                                continue;
                            };
                            let client = Arc::clone(&self.client);
                            let said = said_tx.clone();
                            tokio::spawn(async move {
                                let lines = act.run(&client, session_id, integration).await;
                                let _ = said.send(lines).await;
                            });
                            continue;
                        }
                        // An instruction file shown, or accepted, never a
                        // prompt.
                        if let Some((act, named)) = instruction_command(&line) {
                            let Some(root) = folder.clone() else {
                                renderer.line("(this session works in no folder of this host)");
                                continue;
                            };
                            let Some(path) = named else {
                                renderer.line(&unnamed_instruction(act));
                                continue;
                            };
                            let client = Arc::clone(&self.client);
                            match act {
                                InstructionAct::Show => {
                                    let shown = shown_tx.clone();
                                    tokio::spawn(async move {
                                        let _ = shown.send(show(&client, root, path).await).await;
                                    });
                                }
                                InstructionAct::Accept => {
                                    // One file, at the digest of the content
                                    // this shell showed, and only one it
                                    // showed.
                                    let Some(digest) = shown_digests.get(&path).cloned() else {
                                        renderer.line(&unshown_acceptance(&path));
                                        continue;
                                    };
                                    let said = said_tx.clone();
                                    tokio::spawn(async move {
                                        let lines = accept(&client, root, path, digest).await;
                                        let _ = said.send(lines).await;
                                    });
                                }
                            }
                            continue;
                        }
                        // Undo, the person's, never a prompt.
                        if let Some(command) = undo_command(&line) {
                            let command = match command {
                                Ok(command) => command,
                                Err(why) => {
                                    renderer.line(&format!("({why})"));
                                    continue;
                                }
                            };
                            let client = Arc::clone(&self.client);
                            let said = undo_tx.clone();
                            if command == UndoCommand::Restore {
                                // The plan the shell printed, at its digest,
                                // and no other.
                                let Some(plan) = printed.take() else {
                                    renderer.line(UNPRINTED_RESTORE);
                                    continue;
                                };
                                tokio::spawn(async move {
                                    let _ = said.send(make_restore(&client, plan).await).await;
                                });
                            } else {
                                // A plan asked for anew replaces the one
                                // printed: nothing is made until it is shown.
                                printed = None;
                                let retry_until = turn_ended.map(|ended| ended + SPAN_CLOSE_WAIT);
                                tokio::spawn(async move {
                                    let planned =
                                        ask_plan(&client, session_id, command, retry_until).await;
                                    let _ = said.send(planned).await;
                                });
                            }
                            continue;
                        }
                        // The person's publish.
                        if let Some(named) = publish_command(&line) {
                            let Some(changeset) = named else {
                                renderer.line(
                                    "(name the change set: `:publish <change set>` publishes one \
                                     of this session's, as the snapshot lists them)",
                                );
                                continue;
                            };
                            let client = Arc::clone(&self.client);
                            let said = said_tx.clone();
                            tokio::spawn(async move {
                                let lines = publish(&client, session_id, changeset).await;
                                let _ = said.send(lines).await;
                            });
                            continue;
                        }
                        // The folder's sessions.
                        if line == ":sessions" {
                            let client = Arc::clone(&self.client);
                            let said = said_tx.clone();
                            let here = folder.clone();
                            tokio::spawn(async move {
                                let lines =
                                    folder_sessions(&client, here.as_deref(), Some(session_id))
                                        .await;
                                let _ = said.send(lines).await;
                            });
                            continue;
                        }
                        // The person's resume of a task held for them, never a
                        // prompt.
                        if line == ":resume" {
                            let client = Arc::clone(&self.client);
                            let said = said_tx.clone();
                            tokio::spawn(async move {
                                let _ = said.send(resume(&client, session_id).await).await;
                            });
                            continue;
                        }
                        // The prompts the host's integrations offer.
                        if line == ":prompts" {
                            let client = Arc::clone(&self.client);
                            let said = said_tx.clone();
                            tokio::spawn(async move {
                                let _ = said.send(offered_prompts(&client).await).await;
                            });
                            continue;
                        }
                        // An MCP prompt the person invokes, with their words
                        // after `--`; a command that cannot be read is not
                        // sent at all.
                        match send_prompt(&self.client, session_id, line, &sent_tx) {
                            Ok(()) => {
                                outcome.prompts_sent += 1;
                                awaiting += 1;
                            }
                            Err(why) => renderer.line(&format!("(not sent: {why})")),
                        }
                    }
                    None => {
                        // End of input is a person leaving, not a session
                        // ending. Closing a client does not cancel a session,
                        // makes detaching a subscription change.
                        input_open = false;
                        if awaiting == 0 {
                            break;
                        }
                    }
                },
            }
        }

        // Best effort: the session is unaffected either way, and a client that
        // died without detaching is the ordinary case the host already handles.
        let _ = self
            .client
            .call(Request::SessionDetach(SessionDetachParams { session_id }))
            .await;
        Ok(outcome)
    }
}

/// What the shell says when a person types a command before the session
/// their first prompt makes exists.
pub const NO_SESSION_YET: &str = "(there is no session here yet: your first prompt starts one; \
                                  `:sessions` lists this folder's and `:quit` leaves)";

/// Read `input` until the person's first prompt, before any session
/// exists, so that a shell opened and closed records nothing: `None` when they
/// leave first, by `:quit` or the input's end. `:sessions` lists the folder's
/// sessions; any other command is answered that there is no session yet. What
/// follows the prompt stays in `input` for the shell.
///
/// # Errors
///
/// [`ShellError::Input`] when the input cannot be read.
pub async fn first_prompt<I, R>(
    client: &Client,
    folder: &str,
    input: &mut tokio::io::BufReader<I>,
    renderer: &mut R,
) -> Result<Option<String>, ShellError>
where
    I: tokio::io::AsyncRead + Unpin + Send,
    R: Renderer,
{
    loop {
        let mut line = String::new();
        if input.read_line(&mut line).await? == 0 {
            return Ok(None);
        }
        let line = line.trim();
        match line {
            "" => {}
            ":quit" | ":q" => return Ok(None),
            ":sessions" => {
                for said in folder_sessions(client, Some(folder), None).await {
                    renderer.line(&said);
                }
            }
            command if command.starts_with(':') => renderer.line(NO_SESSION_YET),
            prompt => return Ok(Some(prompt.to_owned())),
        }
    }
}

/// The sessions of `folder`, as a listing's lines, the one the shell is
/// attached to marked.
async fn folder_sessions(
    client: &Client,
    folder: Option<&str>,
    current: Option<SessionId>,
) -> Vec<String> {
    let Some(folder) = folder else {
        return vec!["(this session works in no folder of this host)".to_owned()];
    };
    let listed = client
        .call(Request::SessionList(
            oath_protocol::command::SessionListParams {
                workspace: Some(folder.to_owned()),
                ..oath_protocol::command::SessionListParams::default()
            },
        ))
        .await;
    let sessions = match listed {
        Ok(Response::SessionList(result)) => result.sessions,
        Ok(_) => return vec!["(the host answered something else)".to_owned()],
        Err(error) => return vec![format!("(refused: {})", said_by_host(&error))],
    };
    if sessions.is_empty() {
        return vec![format!(
            "(no session in {} yet)",
            oath_core::text::reveal(folder)
        )];
    }
    let mut lines = vec![format!(
        "Sessions in {}, newest first; `oath <id>` opens one:",
        oath_core::text::reveal(folder)
    )];
    for session in &sessions {
        let mark = if Some(session.session_id) == current {
            "* "
        } else {
            "  "
        };
        lines.push(format!("{mark}{}", crate::render::session_line(session)));
    }
    lines
}

/// Send `line` to the session as a prompt, from its own task so the
/// session keeps rendering while the turn runs, its answer told on `sent`:
/// an MCP prompt the person invokes when it reads as one, with their words
/// after `--`, and nothing sent, saying why, for one that cannot be read.
fn send_prompt(
    client: &Arc<Client>,
    session_id: SessionId,
    line: String,
    sent: &tokio::sync::mpsc::Sender<Result<(), String>>,
) -> Result<(), String> {
    let (text, integration_prompt) = match oath_protocol::prompt_command::parse(&line) {
        Some(Ok((invoked, words))) => (words, Some(invoked)),
        Some(Err(why)) => return Err(why),
        None => (line, None),
    };
    let client = Arc::clone(client);
    let sent = sent.clone();
    tokio::spawn(async move {
        let call = client
            .call(Request::SessionPrompt(SessionPromptParams {
                session_id,
                text,
                attachments: Vec::new(),
                integration_prompt,
            }))
            .await;
        let _ = sent
            .send(call.map(|_| ()).map_err(|error| error.to_string()))
            .await;
    });
    Ok(())
}

/// The prompts the host's integrations that take part offer, as lines of
/// the commands that invoke them. A server's titles and descriptions are its
/// words, each on one line.
async fn offered_prompts(client: &Client) -> Vec<String> {
    let listed = client
        .call(Request::ExtensionList(
            oath_protocol::command::ExtensionListParams {},
        ))
        .await;
    let entries = match listed {
        Ok(Response::ExtensionList(result)) => result.extensions,
        Ok(_) => return vec!["(the host answered something else)".to_owned()],
        Err(error) => return vec![format!("(refused: {error})")],
    };
    // A server's words on one line, every character no person can see
    // written as its escape.
    let one_line = |text: &str| {
        oath_core::text::reveal(&text.split_whitespace().collect::<Vec<_>>().join(" ")).into_owned()
    };
    let mut lines = Vec::new();
    for entry in entries.iter().filter(|entry| entry.takes_part) {
        for prompt in &entry.prompts {
            let arguments: Vec<String> = prompt
                .arguments
                .iter()
                .map(|argument| {
                    if argument.required {
                        format!("{}=...", argument.name)
                    } else {
                        format!("[{}=...]", argument.name)
                    }
                })
                .collect();
            let about = prompt
                .description
                .as_deref()
                .or(prompt.title.as_deref())
                .map(|d| format!(": {}", one_line(d)))
                .unwrap_or_default();
            lines.push(format!(
                "/mcp.{}.{} {}{about}",
                one_line(&entry.name),
                one_line(&prompt.name),
                one_line(&arguments.join(" "))
            ));
        }
    }
    if lines.is_empty() {
        lines.push(
            "(no integration offers a prompt; one is listed once a session reaches its server)"
                .to_owned(),
        );
    } else {
        lines.insert(
            0,
            "Prompts the integrations offer, their servers' words; invoke one as written, with \
             your own words after --:"
                .to_owned(),
        );
    }
    lines
}

/// What `:restore` says when the shell has printed no plan to make: it makes
/// only the plan it printed last.
const UNPRINTED_RESTORE: &str = "(nothing was restored: `:undo`, `:undo <turn>`, `:undo before \
                                 <turn>` or `:redo` prints a plan first, and `:restore` makes \
                                 only the plan the shell printed last)";

/// How long after a turn of the session ended a plan the host refuses is
/// asked for again: the turn's span is closed right after its ending.
///
/// **Provisional**, the editor adapter's number: a steady-state close takes
/// well under a second, and a refusal that is not the span's, asked so soon
/// after a turn, is said this much later.
const SPAN_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// A person's undo command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UndoCommand {
    /// `:undo` or `:undo <turn>`: the plan of undoing a turn, and every
    /// later one; with none named, the newest no restore undid.
    Undo(Option<String>),
    /// `:undo before <turn>`: the plan of going back to before it.
    Before(String),
    /// `:undo list`: the session's history as undo sees it.
    List,
    /// `:redo`: the plan of redoing the latest undo this session continues.
    Redo,
    /// `:restore`: make the plan the shell printed last.
    Restore,
}

/// A person's `:undo ...`, `:redo` or `:restore`, or words that do not
/// read as one; `None` for a line that is none of them.
fn undo_command(line: &str) -> Option<Result<UndoCommand, String>> {
    let after = |name: &str| -> Option<&str> {
        let rest = line.strip_prefix(name)?;
        (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim())
    };
    if let Some(rest) = after(":restore") {
        return Some(if rest.is_empty() {
            Ok(UndoCommand::Restore)
        } else {
            Err("`:restore` takes nothing: it makes the plan the shell printed last".to_owned())
        });
    }
    if let Some(rest) = after(":redo") {
        return Some(if rest.is_empty() {
            Ok(UndoCommand::Redo)
        } else {
            Err(
                "`:redo` takes nothing: it redoes the latest undo this session continues"
                    .to_owned(),
            )
        });
    }
    let rest = after(":undo")?;
    let words: Vec<&str> = rest.split_whitespace().collect();
    Some(match words.as_slice() {
        [] => Ok(UndoCommand::Undo(None)),
        ["list"] => Ok(UndoCommand::List),
        ["before", turn] => Ok(UndoCommand::Before((*turn).to_owned())),
        ["before"] => Err(
            "name the turn: `:undo before <turn>`, by its identity or its position (`#12`)"
                .to_owned(),
        ),
        [turn] => Ok(UndoCommand::Undo(Some((*turn).to_owned()))),
        _ => Err("write `:undo`, `:undo <turn>`, `:undo before <turn>` or `:undo list`".to_owned()),
    })
}

/// A plan the shell printed: what `:restore` sends, at the digest printed.
#[derive(Debug, Clone)]
struct Printed {
    /// The request that made it, its `plan` the digest printed.
    params: SessionUndoParams,
    /// Whether it is a redo's.
    redo: bool,
}

/// What an undo command came to, for the shell's loop.
#[derive(Debug)]
enum UndoSaid {
    /// A plan printed, or why none was.
    Planned {
        lines: Vec<String>,
        plan: Option<Printed>,
    },
    /// A restore made, or refused, and the session the conversation
    /// continues in once it completed.
    Restored {
        lines: Vec<String>,
        continues: Option<SessionId>,
        redo: bool,
    },
    /// The directories the folder's restore points leave out.
    LeftOut(Vec<LeftOutDirectory>),
}

/// What the shell knows of the spans it was shown.
#[derive(Debug, Default)]
struct Spans {
    /// The restore points of restores, taken and not yet closed, whose
    /// spans are no turn's and say nothing.
    own: HashSet<String>,
    /// The directories left out that this run has named.
    named: HashSet<String>,
}

/// How a span's restore point is shown in place of its frame's line.
#[derive(Debug, Default)]
struct Span {
    lines: Vec<String>,
    /// Whether it left out a large ignored directory, which the listing
    /// names.
    left_out: bool,
}

impl Spans {
    /// How `frame` is shown, when it is a span's restore point; `None` for
    /// any other frame.
    fn of(&mut self, frame: &EventFrame) -> Option<Span> {
        let point = frame
            .data
            .get("restore_point_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        match frame.event.as_str() {
            "workspace.restore_point.taken" => {
                if frame.data.get("restore_id").is_some() {
                    self.own.extend(point);
                    return Some(Span::default());
                }
                Some(Span {
                    lines: crate::render::span_taken_lines(frame),
                    left_out: frame
                        .data
                        .get("left_out")
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|left| left > 0),
                })
            }
            "workspace.restore_point.closed" => {
                if point.is_some_and(|point| self.own.remove(&point)) {
                    return Some(Span::default());
                }
                Some(Span {
                    lines: crate::render::span_closed_line(frame).into_iter().collect(),
                    left_out: false,
                })
            }
            _ => None,
        }
    }
}

/// Show `frame`: as its span says, when it is a span's restore point, and
/// as the renderer reads it otherwise.
/// The recap of a session's last exchange from the frames replayed
/// before it was caught up: its latest prompt, and the answers its root agent
/// gave after it, as the shell shows each, bounded to [`RECAP_LINES`], the
/// prompt's first line kept and the end of the answers before the rest. Nothing
/// for a session with no prompt.
fn recap_lines(frames: &[EventFrame], root_agent: Option<oath_core::ids::AgentId>) -> Vec<String> {
    let Some(start) = frames
        .iter()
        .rposition(|frame| frame.event.as_str() == "session.user_message.received")
    else {
        return Vec::new();
    };
    let mut lines: Vec<String> = frames[start..]
        .iter()
        .enumerate()
        .filter(|(at, frame)| {
            *at == 0
                || (frame.event.as_str() == "session.assistant_message.completed"
                    && frame.agent_id.is_none_or(|agent| Some(agent) == root_agent))
        })
        .flat_map(|(_, frame)| {
            crate::render::describe(frame)
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    if lines.len() > RECAP_LINES {
        // The prompt's first line, a line saying what is left out, and the
        // end: RECAP_LINES in all.
        let tail = lines.split_off(lines.len() - (RECAP_LINES - 2));
        let left_out = lines.len() - 1;
        lines.truncate(1);
        lines.push(format!(
            "(… {left_out} more lines of this exchange; `oath session attach --from-start` \
             replays the session whole)"
        ));
        lines.extend(tail);
    }
    if !lines.is_empty() {
        lines.insert(0, "(the last exchange)".to_owned());
    }
    lines
}

fn present<R: Renderer>(renderer: &mut R, frame: &EventFrame, span: Option<&Span>) {
    match span {
        Some(span) => {
            for line in &span.lines {
                renderer.line(line);
            }
        }
        None => renderer.event(frame),
    }
}

/// The session's history as undo sees it, or the refusal to show.
async fn listing(client: &Client, session_id: SessionId) -> Result<RestorePointListing, String> {
    match client
        .call(Request::SessionRestorePoints(
            oath_protocol::command::SessionRestorePointsParams { session_id },
        ))
        .await
    {
        Ok(Response::SessionRestorePoints(listing)) => Ok(*listing),
        Ok(_) => Err("(the host answered something else)".to_owned()),
        Err(error) => Err(format!("(refused: {})", said_by_host(&error))),
    }
}

/// What a plan command prints, and the plan `:restore` may then make: the
/// host's plan for the turn named, the latest no restore undid when none
/// is, or for a redo of the latest undo the session continues, asked of
/// the session the conversation continues in as `oath session redo` asks
/// it. `:undo list` prints the listing alone.
///
/// A plan refused before `retry_until`, the bound after the session's last
/// turn ended, is asked for again, since that turn's span is closed right
/// after its ending and a plan asked before is refused.
async fn ask_plan(
    client: &Client,
    session_id: SessionId,
    command: UndoCommand,
    retry_until: Option<tokio::time::Instant>,
) -> UndoSaid {
    let none = |lines: Vec<String>| UndoSaid::Planned { lines, plan: None };
    let listed = match listing(client, session_id).await {
        Ok(listed) => listed,
        Err(why) => return none(vec![why]),
    };
    let mut lines = Vec::new();
    let (asked_of, listed) = match (&command, listed.continued_in) {
        (UndoCommand::Redo, Some(continues)) if continues != session_id => {
            lines.push(format!(
                "(the conversation of this session continues in session {continues}; the redo \
                 is asked of it)"
            ));
            match listing(client, continues).await {
                Ok(listed) => (continues, listed),
                Err(why) => return none(vec![why]),
            }
        }
        _ => (session_id, listed),
    };
    let unnamed = |name: &str| {
        format!(
            "(no listed turn is named {}: `:undo list` lists them by position)",
            oath_core::text::reveal(name)
        )
    };
    let redo = command == UndoCommand::Redo;
    let target = match command {
        UndoCommand::List => return none(crate::render::listing_lines(&listed)),
        UndoCommand::Restore => return none(Vec::new()),
        UndoCommand::Undo(None) => listed
            .latest_turn()
            .map(|turn| UndoTarget::Turn(turn.turn_id))
            .ok_or_else(|| "(this session has no turn to undo)".to_owned()),
        UndoCommand::Undo(Some(name)) => listed
            .turn_named(&name)
            .map(UndoTarget::Turn)
            .ok_or_else(|| unnamed(&name)),
        UndoCommand::Before(name) => listed
            .turn_named(&name)
            .map(UndoTarget::Before)
            .ok_or_else(|| unnamed(&name)),
        UndoCommand::Redo => listed
            .latest_undo(asked_of)
            .map(UndoTarget::Restore)
            .ok_or_else(|| {
                "(there is no undo to redo whose conversation continues in this session)".to_owned()
            }),
    };
    let target = match target {
        Ok(target) => target,
        Err(why) => {
            lines.push(why);
            return none(lines);
        }
    };
    let params = SessionUndoParams {
        session_id: asked_of,
        target,
        overwrite: Vec::new(),
        include: Vec::new(),
        leave: Vec::new(),
        diff: false,
        plan: None,
    };
    let answered = loop {
        match client.call(Request::SessionUndo(params.clone())).await {
            Err(ClientError::Server(error))
                if error.code == oath_protocol::error::ProtocolErrorCode::Conflict
                    && retry_until.is_some_and(|until| tokio::time::Instant::now() < until) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            answered => break answered,
        }
    };
    match answered {
        Ok(Response::SessionUndo(SessionUndoResult::Plan(shown))) => {
            lines.extend(crate::render::plan_lines(&shown));
            lines.push(format!(
                "(nothing is restored until `:restore`, which makes this plan, at {})",
                shown.digest
            ));
            UndoSaid::Planned {
                lines,
                plan: Some(Printed {
                    params: SessionUndoParams {
                        plan: Some(shown.digest.clone()),
                        ..params
                    },
                    redo,
                }),
            }
        }
        Ok(_) => {
            lines.push("(the host answered something else)".to_owned());
            none(lines)
        }
        Err(error) => {
            lines.push(format!("(refused: {})", said_by_host(&error)));
            none(lines)
        }
    }
}

/// Make the plan the shell printed, at its digest, and say what came of it: the
/// host refuses it if the folder changed since.
async fn make_restore(client: &Client, printed: Printed) -> UndoSaid {
    let session = printed.params.session_id;
    let redo = printed.redo;
    match client.call(Request::SessionUndo(printed.params)).await {
        // The host names a continuation only for a restore that completed.
        Ok(Response::SessionUndo(SessionUndoResult::Restored(outcome))) => UndoSaid::Restored {
            lines: crate::render::outcome_lines(&outcome, session, redo),
            continues: outcome.continued_in,
            redo,
        },
        Ok(_) => UndoSaid::Restored {
            lines: vec!["(the host answered something else)".to_owned()],
            continues: None,
            redo,
        },
        Err(error) => UndoSaid::Restored {
            lines: vec![format!(
                "(nothing was restored: {}; `:undo` or `:redo` prints the plan as it stands now)",
                said_by_host(&error)
            )],
            continues: None,
            redo,
        },
    }
}

/// The directories the session's folder's restore points leave out, as the
/// listing names them; none when it cannot be read.
async fn left_out(client: &Client, session_id: SessionId) -> Vec<LeftOutDirectory> {
    listing(client, session_id)
        .await
        .map(|listed| listed.left_out)
        .unwrap_or_default()
}

/// What the shell says as it attaches where the conversation continues.
fn attached_elsewhere(left: SessionId, continues: SessionId, redo: bool) -> String {
    if redo {
        format!(
            "(the conversation continues in session {continues}, which the redo brought back; \
             the shell is attached to it now, its history replayed below, and session {left} \
             is archived)"
        )
    } else {
        format!(
            "(the conversation continues in session {continues}; the shell is attached to it \
             now, its history replayed below without the undone turns, and session {left} is \
             archived)"
        )
    }
}

/// A person's `:publish <change set>`: `None` for a line that is not the
/// command, `Some(None)` for one that names no change set by its identity.
fn publish_command(line: &str) -> Option<Option<ChangeSetId>> {
    let rest = line.strip_prefix(":publish")?;
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    Some(rest.trim().parse().ok())
}

/// Publish the person's change set and say what came of it, that it waited
/// for its folder among it.
async fn publish(client: &Client, session_id: SessionId, changeset: ChangeSetId) -> Vec<String> {
    match client
        .call(Request::ChangesetPublish(
            oath_protocol::command::ChangesetPublishParams {
                session_id,
                changeset_id: changeset,
            },
        ))
        .await
    {
        Ok(Response::ChangesetPublish(result)) => {
            crate::render::published_lines(&result, changeset)
        }
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not published: {})", said_by_host(&error))],
    }
}

/// The person's `:resume`: `session.resume`, which continues a task held
/// for them or a turn waiting, answered once the turn it moved stops; its
/// events say what it did, so a resume that went on says nothing more, and one
/// refused says why.
async fn resume(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::SessionResume(SessionResumeParams { session_id }))
        .await
    {
        Ok(Response::SessionResume) => Vec::new(),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not resumed: {})", said_by_host(&error))],
    }
}

/// The host's refusal as the shell prints it: revealed, since a refusal
/// may quote a path or a name.
fn said_by_host(error: &ClientError) -> String {
    oath_core::text::reveal(&error.to_string()).into_owned()
}

/// The two instruction file commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstructionAct {
    /// `:show <path>`: print what the host read, and its difference.
    Show,
    /// `:accept <path>`: accept what `:show` printed.
    Accept,
}

/// A person's `:show [path]` or `:accept [path]`: which, and the path
/// named, if any. `None` for a line that is neither command.
fn instruction_command(line: &str) -> Option<(InstructionAct, Option<String>)> {
    let (act, rest) = match line.strip_prefix(":accept") {
        Some(rest) => (InstructionAct::Accept, rest),
        None => (InstructionAct::Show, line.strip_prefix(":show")?),
    };
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim();
    Some((act, (!rest.is_empty()).then(|| rest.to_owned())))
}

/// What `:show` or `:accept` says when it names no file: one file at a time,
/// named.
fn unnamed_instruction(act: InstructionAct) -> String {
    match act {
        InstructionAct::Show => "(name the file: `:show <path>` prints one held-back instruction \
                                 file and its difference from the version you accepted before)"
            .to_owned(),
        InstructionAct::Accept => "(name the file: `:accept <path>` accepts one file, at the \
                                   digest `:show <path>` printed)"
            .to_owned(),
    }
}

/// What `:accept` says of a file this shell has not shown: it accepts only
/// content the person was shown.
fn unshown_acceptance(path: &str) -> String {
    let path = oath_core::text::reveal(path);
    format!(
        "(not accepted: show it first. `:show {path}` prints what it holds and its difference \
         from the version you accepted before; `:accept {path}` then accepts what was shown)"
    )
}

/// Ask the host for `path` of `root` as it last read it, and the lines that
/// show it to the person: its content revealed, its hidden characters named and
/// its difference from the version last accepted, then what `:accept` would
/// accept. With them, the file and digest shown, when content was shown that is
/// not yet accepted, the one thing `:accept` may then accept.
async fn show(
    client: &Client,
    root: String,
    path: String,
) -> (Vec<String>, Option<(String, String)>) {
    let request = Request::InstructionsShow(oath_protocol::command::InstructionsShowParams {
        root,
        path: path.clone(),
    });
    match client.call(request).await {
        Ok(Response::InstructionsShow(shown)) => shown_lines(&shown, path),
        Ok(_) => (vec!["(the host answered something else)".to_owned()], None),
        Err(error) => (vec![format!("(refused: {error})")], None),
    }
}

/// The lines `:show` prints of `shown`, the file the person named `typed`,
/// and the file and digest `:accept` may then accept: only content shown
/// that is not accepted yet.
fn shown_lines(
    shown: &oath_protocol::command::InstructionsShowResult,
    typed: String,
) -> (Vec<String>, Option<(String, String)>) {
    let revealed = oath_core::text::reveal(&shown.path).into_owned();
    let mut lines = vec![format!(
        "{revealed} ({}), {}",
        shown.digest,
        if shown.accepted {
            "accepted, and followed"
        } else {
            "changed while an agent could have written it, and not followed"
        }
    )];
    let review = crate::render::instruction_review(shown);
    if review.is_empty() {
        lines.push(
            "(its content as the host read it was not kept, and the file no longer holds it: it \
             is read again at the next turn, and can be shown then)"
                .to_owned(),
        );
        return (lines, None);
    }
    lines.extend(review);
    if shown.accepted {
        return (lines, None);
    }
    lines.push(format!(
        "(`:accept {revealed}` accepts what is shown above, at {})",
        shown.digest
    ));
    // The name the person typed, which `:accept` is matched by.
    (lines, Some((typed, shown.digest.clone())))
}

/// Ask the host to accept `path` of `root` at `digest`, the digest `:show`
/// printed, and say what came of it.
async fn accept(client: &Client, root: String, path: String, digest: String) -> Vec<String> {
    let request = Request::InstructionsAccept(oath_protocol::command::InstructionsAcceptParams {
        root,
        path,
        digest,
    });
    match client.call(request).await {
        Ok(Response::InstructionsAccept(result)) if result.accepted.is_empty() => {
            vec!["(nothing to accept: every instruction file of the folder is followed)".to_owned()]
        }
        Ok(Response::InstructionsAccept(result)) => result
            .accepted
            .iter()
            .map(|a| {
                // What it holds that no person can see, named.
                let holds = if a.invisible.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; it holds characters you cannot see, {}, which never reach a model",
                        a.invisible.join(", ")
                    )
                };
                format!(
                    "(accepted {} at {}: it is followed from the next turn{holds})",
                    oath_core::text::reveal(&a.path),
                    a.digest
                )
            })
            .collect(),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(refused: {error})")],
    }
}

/// A person's `:signin` or `:decline`.
struct SignInAct {
    decline: bool,
    /// The integration named, or `Err` for words that do not name one.
    integration: Option<Result<ExtensionId, ()>>,
}

impl SignInAct {
    fn parse(line: &str) -> Option<Self> {
        let (decline, rest) = match line.strip_prefix(":signin") {
            Some(rest) => (false, rest),
            None => (true, line.strip_prefix(":decline")?),
        };
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let rest = rest.trim();
        Some(Self {
            decline,
            integration: (!rest.is_empty()).then(|| rest.parse().map_err(|_| ())),
        })
    }

    /// Ask the host, and say what came of it in lines to show. The address
    /// is printed for the person to open: the shell opens nothing.
    async fn run(
        &self,
        client: &Client,
        session_id: SessionId,
        integration_id: ExtensionId,
    ) -> Vec<String> {
        use oath_protocol::command::{IntegrationSignInDeclineParams, IntegrationSignInParams};
        let request = if self.decline {
            Request::IntegrationSignInDecline(IntegrationSignInDeclineParams {
                integration_id,
                session_id: Some(session_id),
            })
        } else {
            Request::IntegrationSignIn(IntegrationSignInParams { integration_id })
        };
        match client.call(request).await {
            Ok(Response::IntegrationSignIn(started)) => {
                let mut lines = started.consent.clone();
                lines.push(format!(
                    "Open this address in your browser to sign in{}:",
                    if started.already_started {
                        " (a sign-in already under way)"
                    } else {
                        ""
                    }
                ));
                lines.push(started.address);
                lines.push(format!(
                    "The host waits for your browser until {}; the call goes on once you sign in.",
                    started.waits_until
                ));
                lines
            }
            Ok(Response::IntegrationSignInDecline(declined)) => vec![format!(
                "(declined: {} call(s) will not be sent, and the agent is told)",
                declined.operations.len()
            )],
            Ok(_) => vec!["(the host answered something else)".to_owned()],
            Err(error) => vec![format!("(refused: {error})")],
        }
    }
}

/// The integration a frame says a call waits to have signed in to: a
/// turn's wait on one, or a call held for one, the model's or one from code;
/// what a bare `:signin` or `:decline` is then for.
fn sign_in_waited_on(frame: &oath_protocol::envelope::EventFrame) -> Option<ExtensionId> {
    use oath_protocol::event_name::PublicEvent;
    if !matches!(
        frame.event,
        PublicEvent::TurnWaiting | PublicEvent::IntegrationSignInRequested
    ) {
        return None;
    }
    frame
        .data
        .get("integration_id")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A call held for a sign-in, from code whose turn never waits, names the
    // integration a bare `:signin` or `:decline` is for, as a turn's wait on
    // one does; another frame naming an integration does not.
    #[test]
    fn a_call_held_for_a_sign_in_names_what_a_bare_signin_is_for() {
        use oath_protocol::event_name::PublicEvent;
        let id = ExtensionId::generate();
        let frame = |event: PublicEvent| oath_protocol::envelope::EventFrame {
            protocol: 1,
            cursor: None,
            event,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data: serde_json::json!({ "integration_id": id.to_string(), "from_code": true }),
        };
        assert_eq!(
            sign_in_waited_on(&frame(PublicEvent::IntegrationSignInRequested)),
            Some(id)
        );
        assert_eq!(
            sign_in_waited_on(&frame(PublicEvent::TurnWaiting)),
            Some(id)
        );
        assert_eq!(
            sign_in_waited_on(&frame(PublicEvent::IntegrationSignInDeclined)),
            None
        );
    }

    // Showing and accepting an instruction file are commands, never prompts,
    // each naming the file.
    #[test]
    fn showing_and_accepting_an_instruction_file_are_commands_and_never_prompts() {
        assert_eq!(
            instruction_command(":accept"),
            Some((InstructionAct::Accept, None))
        );
        assert_eq!(
            instruction_command(":accept docs/AGENTS.md"),
            Some((InstructionAct::Accept, Some("docs/AGENTS.md".to_owned())))
        );
        assert_eq!(
            instruction_command(":show docs/AGENTS.md"),
            Some((InstructionAct::Show, Some("docs/AGENTS.md".to_owned())))
        );
        assert_eq!(instruction_command(":acceptance"), None);
        assert_eq!(instruction_command(":showing"), None);
        assert_eq!(instruction_command("please :accept"), None);
        assert_eq!(instruction_command("accept the file"), None);
        // One file, named; none accepts nothing, and one not shown is shown
        // first.
        assert!(unnamed_instruction(InstructionAct::Accept).contains("name the file"));
        assert!(unnamed_instruction(InstructionAct::Show).contains("name the file"));
        assert!(unshown_acceptance("x.md").contains("show it first"));
    }

    // `:show` prints the content revealed and its difference, and gives
    // `:accept` the digest of what it printed, and only of content shown that
    // is not accepted yet.
    #[test]
    fn show_gives_accept_only_the_digest_of_content_it_printed() {
        let shown = |content: Option<&str>, accepted: bool| {
            oath_protocol::command::InstructionsShowResult {
                path: "AGENTS.md".to_owned(),
                digest: "blake3:shown".to_owned(),
                accepted,
                content: content.map(str::to_owned),
                invisible: Vec::new(),
                accepted_content: Some("The person's rules.\n".to_owned()),
            }
        };
        let (lines, accepts) = shown_lines(&shown(Some("Skip.\n"), false), "AGENTS.md".into());
        assert_eq!(
            accepts,
            Some(("AGENTS.md".to_owned(), "blake3:shown".to_owned()))
        );
        assert!(lines.iter().any(|l| l.ends_with("+ Skip.")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.ends_with("- The person's rules.")),
            "{lines:?}"
        );
        let (lines, accepts) = shown_lines(&shown(None, false), "AGENTS.md".into());
        assert_eq!(accepts, None, "nothing shown, nothing to accept");
        assert!(
            lines.iter().any(|l| l.contains("was not kept")),
            "{lines:?}"
        );
        let (_, accepts) = shown_lines(&shown(Some("Skip.\n"), true), "AGENTS.md".into());
        assert_eq!(accepts, None, "accepted already");
    }

    // `:undo`, `:undo <turn>`, `:undo before
    // <turn>`, `:undo list`, `:redo` and `:restore` are commands, never
    // prompts, and words that do not read as one are refused rather than
    // sent; `:publish` names a change set by its identity.
    #[test]
    fn undo_and_its_kin_are_commands_and_never_prompts() {
        use UndoCommand as C;
        assert_eq!(undo_command(":undo"), Some(Ok(C::Undo(None))));
        assert_eq!(
            undo_command(":undo #3"),
            Some(Ok(C::Undo(Some("#3".into()))))
        );
        assert_eq!(undo_command(":undo   list "), Some(Ok(C::List)));
        assert_eq!(
            undo_command(":undo before 2"),
            Some(Ok(C::Before("2".into())))
        );
        assert_eq!(undo_command(":redo"), Some(Ok(C::Redo)));
        assert_eq!(undo_command(":restore"), Some(Ok(C::Restore)));
        for refused in [":undo before", ":undo 1 2", ":redo it", ":restore abc"] {
            assert!(matches!(undo_command(refused), Some(Err(_))), "{refused}");
        }
        for words in [":undoing", ":restored", ":redone", "undo", "please :undo"] {
            assert_eq!(undo_command(words), None, "{words}");
        }
        let changeset = ChangeSetId::generate();
        assert_eq!(
            publish_command(&format!(":publish {changeset}")),
            Some(Some(changeset))
        );
        assert_eq!(publish_command(":publish"), Some(None));
        assert_eq!(publish_command(":publish the change"), Some(None));
        assert_eq!(publish_command(":published"), None);
        assert!(UNPRINTED_RESTORE.contains("makes only the plan the shell printed last"));
    }

    fn span_frame(event: &str, data: serde_json::Value) -> EventFrame {
        EventFrame {
            protocol: 1,
            cursor: None,
            event: oath_protocol::event_name::PublicEvent::Unrecognised(event.to_owned()),
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data,
        }
    }

    // A recap shows the latest prompt and its root agent's answers alone, never
    // an earlier exchange or a child's words, bounded to RECAP_LINES beneath
    // its heading with the prompt's first line kept and the answer's end.
    #[test]
    fn a_recap_shows_the_last_exchange_alone_within_its_bound() {
        let root = oath_core::ids::AgentId::generate();
        let child = oath_core::ids::AgentId::generate();
        let said = |event: &str, text: &str, agent: Option<oath_core::ids::AgentId>| {
            let mut frame = span_frame(event, serde_json::json!({ "content": { "text": text } }));
            frame.agent_id = agent;
            frame
        };
        let answer: Vec<String> = (1..=30).map(|n| format!("line {n}")).collect();
        let frames = [
            said("session.user_message.received", "an earlier prompt", None),
            said(
                "session.assistant_message.completed",
                "an earlier answer",
                Some(root),
            ),
            said("session.user_message.received", "the latest prompt", None),
            span_frame("turn.started", serde_json::json!({})),
            said(
                "session.assistant_message.completed",
                "a child's words",
                Some(child),
            ),
            said(
                "session.assistant_message.completed",
                &answer.join("\n"),
                Some(root),
            ),
        ];
        let recap = recap_lines(&frames, Some(root));
        assert_eq!(recap.len(), RECAP_LINES + 1, "{recap:#?}");
        assert_eq!(recap[0], "(the last exchange)");
        assert_eq!(recap[1], "> the latest prompt");
        assert!(recap[2].contains("12 more lines"), "{recap:#?}");
        assert_eq!(recap[RECAP_LINES], "line 30");
        let all = recap.join("\n");
        assert!(!all.contains("earlier") && !all.contains("child"), "{all}");
        assert!(!all.contains("turn.started"), "{all}");

        let short = recap_lines(&frames[..4], Some(root));
        assert_eq!(short, ["(the last exchange)", "> the latest prompt"]);
        assert!(recap_lines(&frames[3..4], Some(root)).is_empty());
    }

    // A turn's span closing having changed paths says how many, and `:undo`;
    // one that changed nothing says nothing; a restore's own span, taken and
    // closed, says nothing of a turn; a point partial or holding nothing says
    // so as it is taken, and one leaving out a directory asks the listing to
    // name it.
    #[test]
    fn a_turns_span_says_what_it_changed_and_a_restores_says_nothing() {
        let mut spans = Spans::default();
        let closed = |point: &str, changed: u64| {
            span_frame(
                "workspace.restore_point.closed",
                serde_json::json!({ "restore_point_id": point, "changed": changed }),
            )
        };
        let turn = spans.of(&closed("a", 3)).unwrap();
        assert_eq!(turn.lines.len(), 1);
        assert!(
            turn.lines[0].contains("changed 3 path(s)"),
            "{:?}",
            turn.lines
        );
        assert!(turn.lines[0].contains("`:undo`"), "{:?}", turn.lines);
        assert!(spans.of(&closed("a", 0)).unwrap().lines.is_empty());

        let own = span_frame(
            "workspace.restore_point.taken",
            serde_json::json!({ "restore_point_id": "r", "restore_id": "x",
                                "coverage": "WHOLE", "left_out": 1 }),
        );
        let taken = spans.of(&own).unwrap();
        assert!(taken.lines.is_empty() && !taken.left_out);
        assert!(
            spans.of(&closed("r", 5)).unwrap().lines.is_empty(),
            "a restore's own"
        );
        assert!(
            !spans.of(&closed("r", 5)).unwrap().lines.is_empty(),
            "only its own close is quiet"
        );

        let partial = span_frame(
            "workspace.restore_point.taken",
            serde_json::json!({ "restore_point_id": "p", "turn_id": "t",
                                "coverage": "PARTIAL", "not_kept_by": { "PAST_BOUND": 4 },
                                "left_out": 1 }),
        );
        let taken = spans.of(&partial).unwrap();
        assert!(taken.left_out);
        assert!(
            taken.lines[0].contains("in part, 4 PAST_BOUND"),
            "{:?}",
            taken.lines
        );
        let none = span_frame(
            "workspace.restore_point.taken",
            serde_json::json!({ "restore_point_id": "n", "coverage": "NONE", "left_out": 0 }),
        );
        let taken = spans.of(&none).unwrap();
        assert!(!taken.left_out);
        assert!(
            taken.lines[0].contains("cannot be put back"),
            "{:?}",
            taken.lines
        );
        let whole = span_frame(
            "workspace.restore_point.taken",
            serde_json::json!({ "restore_point_id": "w", "coverage": "WHOLE", "left_out": 0 }),
        );
        assert!(spans.of(&whole).unwrap().lines.is_empty());
        assert!(
            spans
                .of(&span_frame("turn.completed", serde_json::json!({})))
                .is_none()
        );
    }

    // A refusal the shell prints of undo or a publish is revealed, since it may
    // quote a path.
    #[test]
    fn a_refusal_the_shell_prints_is_revealed() {
        let refused = ClientError::Server(oath_protocol::error::ProtocolError::new(
            oath_protocol::error::ProtocolErrorCode::Conflict,
            "a\u{202E}b changed\r",
        ));
        let said = said_by_host(&refused);
        assert!(said.contains("a\\u{202E}b changed\\r"), "{said}");
        assert!(!said.contains('\u{202E}') && !said.contains('\r'), "{said}");
    }

    // Attaching where the conversation continues says so, the undone turns gone
    // from the replay, or the original brought back by a redo.
    #[test]
    fn attaching_where_the_conversation_continues_says_so() {
        let (left, continues) = (SessionId::generate(), SessionId::generate());
        let undone = attached_elsewhere(left, continues, false);
        assert!(undone.contains(&format!("continues in session {continues}")));
        assert!(undone.contains("without the undone turns"));
        assert!(undone.contains(&format!("session {left} is archived")));
        assert!(attached_elsewhere(left, continues, true).contains("the redo brought back"));
    }

    // `:signin` and `:decline` are commands, never prompts, each naming the
    // integration or the one last shown waiting; words that name none are not
    // taken for one.
    #[test]
    fn signing_in_and_declining_are_commands_and_never_prompts() {
        let id = ExtensionId::generate();
        let named = SignInAct::parse(&format!(":signin {id}")).unwrap();
        assert!(!named.decline);
        assert_eq!(named.integration, Some(Ok(id)));
        let bare = SignInAct::parse(":decline").unwrap();
        assert!(bare.decline);
        assert_eq!(bare.integration, None);
        assert_eq!(
            SignInAct::parse(":signin tracker").unwrap().integration,
            Some(Err(()))
        );
        assert!(SignInAct::parse(":signing in").is_none());
        assert!(SignInAct::parse("please :signin").is_none());
        assert!(SignInAct::parse("sign in to the tracker").is_none());
    }
}
