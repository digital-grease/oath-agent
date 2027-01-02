//! The basic shell: attach, watch, prompt, leave.
//!
//! It is deliberately simple. What it must not get wrong: closing this and
//! reopening it leaves the session exactly where it was, and the second run
//! picks up the history the first one missed.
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
//! `:resume` continues it, as `oath session resume` does. `:cancel` cancels the
//! running turn, as `oath session cancel` does, before the shell reads its next
//! line; the full-screen client's Ctrl-C sends it.

use std::sync::Arc;

use std::collections::HashSet;
use std::path::Path;

use oath_core::ids::{ChangeSetId, ExtensionId, SessionId};
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCancelParams, SessionDetachParams,
    SessionPromptParams, SessionResumeParams, SessionSayParams, SessionUndoParams,
    SessionUndoResult,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{LeftOutDirectory, RestorePointListing, SaidTo, UndoTarget};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use tokio::io::AsyncBufReadExt;

use crate::giving::Typed;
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
    /// Whether the person left the session for a new one in its folder,
    /// by `:new`, which their next prompt starts: the session goes on, and the
    /// opening asks for that prompt.
    pub new_session: bool,
}

/// How many lines a recap of the last exchange shows.
///
/// **Provisional**: twenty lines show a prompt and the start of a long answer
/// on one screen, leaving the rest of it for the person to scroll to with
/// `--from-start`.
pub const RECAP_LINES: usize = 20;

/// Where the shell's input comes from: what the person gave, a line or a
/// prompt at a time.
///
/// A stream of lines is one, as the line shell reads standard input; the
/// full-screen client's input box is another, handing over each prompt
/// whole, however many lines it holds.
pub trait LineSource: Send {
    /// The next line or prompt the person gave, without its line ending;
    /// `None` once their input ended.
    ///
    /// Cancel safe: the shell waits on it beside the session's frames, and
    /// a call dropped before it completes loses nothing the person gave.
    fn next_line(&mut self) -> impl Future<Output = std::io::Result<Option<String>>> + Send;
}

impl<R: tokio::io::AsyncBufRead + Unpin + Send> LineSource for tokio::io::Lines<R> {
    fn next_line(&mut self) -> impl Future<Output = std::io::Result<Option<String>>> + Send {
        tokio::io::Lines::next_line(self)
    }
}

impl<S: LineSource> LineSource for &mut S {
    fn next_line(&mut self) -> impl Future<Output = std::io::Result<Option<String>>> + Send {
        (**self).next_line()
    }
}

/// A buffered reader read a line at a time where nothing waits beside it:
/// what is not yet read stays in the reader, for the shell after it.
struct ReadLines<'a, I>(&'a mut tokio::io::BufReader<I>);

impl<I: tokio::io::AsyncRead + Unpin + Send> LineSource for ReadLines<'_, I> {
    async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        let mut line = String::new();
        if self.0.read_line(&mut line).await? == 0 {
            return Ok(None);
        }
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        Ok(Some(line))
    }
}

/// The prompt that makes a session, and the files its person gave with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirstPrompt {
    /// The prompt.
    pub text: String,
    /// The files, given to the session once it is there.
    pub files: Vec<crate::giving::Wanted>,
}

impl From<String> for FirstPrompt {
    fn from(text: String) -> Self {
        Self {
            text,
            files: Vec::new(),
        }
    }
}

/// The presentation client.
#[derive(Debug)]
pub struct Shell {
    client: Arc<Client>,
    session_id: SessionId,
    /// A prompt to send as the shell attaches, as if typed: the first
    /// prompt of a session made by it, and the files given with it.
    first_prompt: Option<FirstPrompt>,
    /// Whether the shell recaps the session's last exchange from what it
    /// replays rather than showing the replay.
    recap: bool,
    /// Whether each line is a prompt of its own, taken once the turn before
    /// it ended, rather than said to a turn at work.
    one_by_one: bool,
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
            one_by_one: false,
        }
    }

    /// The same shell, sending `prompt` as it attaches, as if the person
    /// typed it: a session's first prompt, which made it.
    #[must_use]
    pub fn with_first_prompt(mut self, prompt: impl Into<FirstPrompt>) -> Self {
        self.first_prompt = Some(prompt.into());
        self
    }

    /// The same shell, where `one_by_one`, each line a prompt of its own, taken
    /// once the turn before it ended: for lines nobody types as they see the
    /// turn work, a file's or another program's.
    #[must_use]
    pub const fn taking_lines_one_by_one(mut self, one_by_one: bool) -> Self {
        self.one_by_one = one_by_one;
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
        events: EventStream,
        input: I,
        renderer: &mut R,
        resume_from: Option<EventCursor>,
    ) -> Result<ShellOutcome, ShellError>
    where
        I: tokio::io::AsyncRead + Unpin + Send,
        R: Renderer,
    {
        self.run_from(
            events,
            tokio::io::BufReader::new(input).lines(),
            renderer,
            resume_from,
        )
        .await
    }

    /// [`Self::run`], its input any [`LineSource`]: the full-screen
    /// client's input box, which hands over each prompt whole, as well as a
    /// stream of lines.
    ///
    /// # Errors
    ///
    /// As [`Self::run`].
    pub async fn run_from<S, R>(
        &self,
        mut events: EventStream,
        lines: S,
        renderer: &mut R,
        resume_from: Option<EventCursor>,
    ) -> Result<ShellOutcome, ShellError>
    where
        S: LineSource,
        R: Renderer,
    {
        self.run_on(&mut events, lines, renderer, resume_from).await
    }

    /// [`Self::run_from`] on a connection's frames it borrows, so that
    /// after `:new` the same connection serves the session that follows.
    ///
    /// # Errors
    ///
    /// As [`Self::run`].
    pub async fn run_on<S, R>(
        &self,
        events: &mut EventStream,
        mut lines: S,
        renderer: &mut R,
        resume_from: Option<EventCursor>,
    ) -> Result<ShellOutcome, ShellError>
    where
        S: LineSource,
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
            new_session: false,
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
        // What was printed of each change of their settings proposed, which a
        // yes is to.
        let proposals_printed = oath_protocol::proposal_words::Printed::default();
        let mut shown_digests: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        // The questions the session waits on its person for, which `:a` and
        // `:answer` name; whether each frame is shown raw as well (`:verbose`);
        // and how many `session.caught_up` frames are of an attach made only to
        // read the session, not shown.
        let mut questions = crate::questions::Questions::default();
        // The tasks agent programs have, by name, which `:tell` names.
        let mut programs = Programs::default();
        let mut verbose = false;
        let mut quiet_caught_up = 0u32;
        // Whether the replay of this run's attach is over, so a frame is
        // live: only a live question or turn's end rings the bell and marks
        // the title, never one replayed.
        let mut live = false;
        if let Response::SessionAttach(result) = attached {
            questions.from_snapshot(&result.snapshot);
            programs.is_at(&result.snapshot);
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

        let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel::<Sent>(8);
        // The files the person gives with their next message, and what the host says of each.
        let mut giving = crate::giving::Giving::default();
        let (given_tx, mut given_rx) = tokio::sync::mpsc::channel::<crate::giving::Answered>(8);
        let (wanted_tx, mut wanted_rx) =
            tokio::sync::mpsc::channel::<Result<Vec<crate::giving::Wanted>, String>>(8);
        let (said_tx, mut said_rx) = tokio::sync::mpsc::channel::<Vec<String>>(8);
        // Each page its agents' browser is watched on, served for as long as this shell is open.
        let (watched, _) = tokio::sync::watch::channel(false);
        // The model the session's route holds and the level its turns
        // prefer, read again quietly where they may have changed, for the
        // full-screen client's header; and whether this turn's were read yet.
        let (heading_tx, mut heading_rx) = tokio::sync::mpsc::channel::<Heading>(4);
        // What `:pin` alone offers to pick from, and the lines that say it.
        let (choices_tx, mut choices_rx) =
            tokio::sync::mpsc::channel::<(crate::render::Choices, Vec<String>)>(4);
        let mut headed = false;
        // What `:show` printed: the lines, and the file and digest a person
        // was shown, when it showed content that is not yet accepted.
        let (shown_tx, mut shown_rx) =
            tokio::sync::mpsc::channel::<(Vec<String>, Option<(String, String)>)>(8);
        // What an undo command came.
        let (undo_tx, mut undo_rx) = tokio::sync::mpsc::channel::<UndoSaid>(8);
        // What a command shows apart from the session's history, under its
        // title.
        let (overlay_tx, mut overlay_rx) = tokio::sync::mpsc::channel::<(String, Vec<String>)>(8);
        let (kept_tx, mut kept_rx) = tokio::sync::mpsc::channel::<crate::kept::Came>(8);
        // The program what is typed next goes to, where it was asked for apart.
        let mut typing_to: Option<oath_core::ids::ProcessId> = None;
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
        // The message that goes next, its files answered.
        let mut to_send: Option<String> = None;
        // The prompt that made the session, sent as if typed.
        if let Some(FirstPrompt { text, files }) = self.first_prompt.clone() {
            for wanted in files {
                giving.add(wanted);
            }
            to_send = giving.message(text);
            giving.go_on(&self.client, Some(session_id), &given_tx);
        }

        loop {
            // An MCP prompt the person invokes, with their words after `--`; a command that
            // cannot be read is not sent at all.
            while let Some(line) = to_send.take().or_else(|| giving.waited(renderer)) {
                // An answer to the agent's question takes the files as a message does.
                if let Some(command) = oath_protocol::client_commands::named(&line)
                    && command.name == ":answer"
                {
                    match question_answer(&mut questions, after_name(command, &line)) {
                        Err(why) => renderer.line(&format!("(not answered: {why})")),
                        Ok((question, words)) => {
                            let client = Arc::clone(&self.client);
                            let (files, sent) = (giving.take(renderer), sent_tx.clone());
                            awaiting += 1;
                            tokio::spawn(async move {
                                let _ = sent
                                    .send(answer(&client, question, words, files).await)
                                    .await;
                            });
                        }
                    }
                    continue;
                }
                let (line, saying) = match saying(&line, self.one_by_one) {
                    Ok(said) => said,
                    Err(why) => {
                        renderer.line(&why);
                        continue;
                    }
                };
                // A prompt kept for the next turn would answer the question
                // the turn waits on.
                if saying == Saying::Next && !self.one_by_one && questions.waiting() {
                    renderer.line(
                        "(not sent: your agent waits for you to answer its question first, with \
                         `:answer`)",
                    );
                    continue;
                }
                let files = giving.take(renderer);
                match send_prompt(&self.client, session_id, line, saying, files, &sent_tx) {
                    Ok(()) => {
                        outcome.prompts_sent += 1;
                        awaiting += 1;
                    }
                    Err((why, files)) => {
                        giving.put_back(files, renderer);
                        renderer.line(&format!("(not sent: {why})"));
                    }
                }
            }
            if !input_open && awaiting == 0 && !giving.holds() {
                break;
            }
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
                        if mine {
                            questions.frame(&frame);
                            programs.frame(&frame);
                        }
                        // The end of the replay of an attach made only to
                        // read the session: nothing was replayed.
                        if mine
                            && quiet_caught_up > 0
                            && frame.event.as_str() == "session.caught_up"
                        {
                            quiet_caught_up -= 1;
                            continue;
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
                            && frame.event == PublicEvent::UserMessageReceived
                        {
                            outcome.recap_from = outcome.cursor.or(Some(EventCursor::BEGINNING));
                        }
                        // A recap's replay, held until it is caught up and
                        // then shown as its last exchange.
                        if mine && let Some(held) = recapping.as_mut() {
                            if frame.event.as_str() == "session.caught_up" {
                                renderer.recap(held, root_agent);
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
                        // Each frame raw as well, while the person asked
                        // for it, revealed.
                        if mine && verbose {
                            renderer.line(&raw_line(&frame));
                        }
                        // A live question, or the root's turn ended: the
                        // session wants its person.
                        if mine
                            && live
                            && let Some(why) = crate::render::wanted(&frame, root_agent)
                        {
                            renderer.wants_person(why);
                        }
                        if mine && frame.event.as_str() == "session.caught_up" {
                            live = true;
                        }
                        // A span's restore point, shown as the shell says it
                        // rather than as its line.
                        let span = if mine { spans.of(&frame) } else { None };
                        if mine && frame.event.as_str() == "turn.completed" {
                            turn_ended = Some(tokio::time::Instant::now());
                        }
                        // The header's model and level, read again quietly
                        // where they may have changed: a turn's first model
                        // call has chosen its route, and its end may have
                        // moved it. An attach that replays nothing, its
                        // `session.caught_up` passed over.
                        if mine && live && heading_due(&frame, &mut headed) {
                            quiet_caught_up += 1;
                            let client = Arc::clone(&self.client);
                            let heading = heading_tx.clone();
                            tokio::spawn(async move {
                                if let Some(read) = heading_now(&client, session_id).await {
                                    let _ = heading.send(read).await;
                                }
                            });
                        }
                        // A change of their settings its agent proposes is shown
                        // whole as it comes, so that a yes is to what stands there.
                        let proposed = oath_protocol::proposal_words::proposed_in(&frame)
                            .filter(|_| mine && live);
                        if let Some(number) = proposed {
                            self.ask_of_proposals(
                                session_id,
                                oath_protocol::proposal_words::OfProposals::Show(number),
                                &proposals_printed,
                                &said_tx,
                            );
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
                            if proposed.is_none() {
                                present(renderer, &frame, span.as_ref());
                            }
                            continue;
                        }
                        if mine {
                            // A frame may carry no session, and a client must
                            // not discard one that does not.
                            present(renderer, &frame, span.as_ref());
                        }
                    }
                    None => {
                        renderer.ended("(the host closed the connection)");
                        break;
                    }
                },

                Some(said) = said_rx.recv() => {
                    for line in said {
                        renderer.line(&line);
                    }
                },

                Some(read) = heading_rx.recv() => {
                    renderer.heading(read.model.as_deref(), read.reasoning.as_deref());
                },

                Some((choices, lines)) = choices_rx.recv() => {
                    renderer.choose(&choices, &lines);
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
                                    questions.from_snapshot(&result.snapshot);
                                    programs.is_at(&result.snapshot);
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

                Some((title, lines)) = overlay_rx.recv() => {
                    renderer.overlay(&title, &lines);
                },

                Some(came) = kept_rx.recv() => {
                    use crate::kept::Came;
                    match came {
                        Came::Said(lines) => for line in lines {
                            renderer.line(&line);
                        },
                        Came::Listed(lines) => renderer.overlay("processes", &lines),
                        Came::More(more) => renderer.followed(more),
                        Came::Ask(id, named) if input_open => {
                            typing_to = Some(id);
                            renderer.asks(
                                &format!(
                                    "what to type to {named}: it is shown to nobody, kept nowhere, \
                                     and taken out of what it prints; empty, nothing is typed"
                                ),
                                true,
                            );
                        }
                        Came::Ask(..) => {}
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

                Some(Sent { said, unused }) = sent_rx.recv() => {
                    awaiting = awaiting.saturating_sub(1);
                    if let Some(said) = said {
                        renderer.line(&said);
                    }
                    giving.put_back(unused, renderer);
                },

                Some(wanted) = wanted_rx.recv() => {
                    giving.came(wanted, renderer);
                    giving.go_on(&self.client, Some(session_id), &given_tx);
                },

                Some(answered) = given_rx.recv() => {
                    giving.answered(answered, renderer);
                    if !input_open {
                        // Nobody is there to answer what it needs.
                        giving.typed("", renderer);
                    }
                    giving.go_on(&self.client, Some(session_id), &given_tx);
                },

                line = lines.next_line(), if input_open => match line? {
                    Some(line) => {
                        // What a file they give needs of them: its password as they typed
                        // it, or a yes.
                        if let Some(process_id) = typing_to.take() {
                            renderer.asked_no_more();
                            if line.is_empty() {
                                renderer.line("(nothing is typed)");
                                continue;
                            }
                            let client = Arc::clone(&self.client);
                            let tell = kept_tx.clone();
                            let params = oath_protocol::processes::ProcessTypeParams {
                                process_id,
                                text: line,
                                line: true,
                                secret: true,
                                close: false,
                            };
                            tokio::spawn(async move {
                                let _ = tell.send(crate::kept::typed(&client, params).await).await;
                            });
                            continue;
                        }
                        let line = match giving.typed(&line, renderer) {
                            Typed::Line => line,
                            Typed::Answer => {
                                giving.go_on(&self.client, Some(session_id), &given_tx);
                                continue;
                            }
                            Typed::Message(line) => {
                                to_send = giving.message(line);
                                continue;
                            }
                        };
                        let line = line.trim().to_owned();
                        if line.is_empty() {
                            continue;
                        }
                        if matches!(line.as_str(), ":quit" | ":q") {
                            break;
                        }
                        // A command is never sent as a prompt, a mistyped
                        // one neither; one this shell does not offer says
                        // why, from the one table.
                        let command = oath_protocol::client_commands::named(&line);
                        if command.is_none() && oath_protocol::client_commands::unknown(&line) {
                            renderer.line(&unknown_command(&line));
                            continue;
                        }
                        if let Some(command) = command
                            && let oath_protocol::Offered::No(why) = command.line_shell
                        {
                            renderer.line(&format!("({} is not offered here: {why})", command.name));
                            continue;
                        }
                        let rest = command.map_or("", |command| after_name(command, &line));
                        match command.map(|command| command.name) {
                            Some(":quit") => break,
                            Some(":help") => {
                                renderer.overlay("commands", &help_lines());
                                continue;
                            }
                            Some(":verbose") => {
                                verbose = !verbose;
                                renderer.line(if verbose {
                                    "(each frame is shown raw as well; `:verbose` again stops)"
                                } else {
                                    "(frames are shown in words alone)"
                                });
                                continue;
                            }
                            Some(":thinking") => {
                                let shown = renderer.turn_thinking();
                                renderer.line(if shown {
                                    "(what a model says as it works is shown; `:thinking` again \
                                     hides what comes after)"
                                } else {
                                    "(what a model says as it works is hidden from here on; \
                                     `:thinking` again shows it)"
                                });
                                continue;
                            }
                            Some(":attach") => {
                                attach(&mut giving, rest, folder.as_deref(), &wanted_tx);
                                continue;
                            }
                            Some(":detach") => {
                                giving.leave(rest, renderer);
                                continue;
                            }
                            Some(":new") => {
                                // The session goes on; the opening asks for
                                // the prompt that starts the new one.
                                outcome.new_session = true;
                                break;
                            }
                            Some(":a") => {
                                match approval_answer(&mut questions, rest) {
                                    Err(why) => renderer.line(&format!("(not answered: {why})")),
                                    Ok(Answering::Confirm(lines)) => {
                                        for said in lines {
                                            renderer.line(&said);
                                        }
                                    }
                                    Ok(Answering::Send(approval, answer)) => {
                                        let client = Arc::clone(&self.client);
                                        let said = said_tx.clone();
                                        tokio::spawn(async move {
                                            let lines = resolve(&client, approval, answer).await;
                                            let _ = said.send(lines).await;
                                        });
                                    }
                                }
                                continue;
                            }
                            Some(":answer" | ":next" | ":now") => {
                                to_send = giving.message(line);
                                continue;
                            }
                            Some(":show approval") => {
                                match crate::questions::approval_named(
                                    &questions,
                                    Some(rest).filter(|rest| !rest.is_empty()),
                                ) {
                                    Err(why) => renderer.line(&format!("({why})")),
                                    Ok(approval) => {
                                        let client = Arc::clone(&self.client);
                                        let shown = overlay_tx.clone();
                                        tokio::spawn(async move {
                                            let lines = inspect_approval(&client, approval).await;
                                            let title = format!(
                                                "approval …{}",
                                                oath_core::ids::short_form(&approval)
                                            );
                                            let _ = shown.send((title, lines)).await;
                                        });
                                    }
                                }
                                continue;
                            }
                            Some(":tell") => {
                                match oath_protocol::program_words::spoken_to(
                                    &programs.0,
                                    rest,
                                    crate::render::TYPED.tell,
                                ) {
                                    Err(why) => renderer.line(&format!("({why})")),
                                    Ok((task, words)) => {
                                        let client = Arc::clone(&self.client);
                                        let said = said_tx.clone();
                                        tokio::spawn(async move {
                                            let lines = tell(&client, task, words).await;
                                            let _ = said.send(lines).await;
                                        });
                                    }
                                }
                                continue;
                            }
                            Some(":processes") => {
                                tokio::spawn(crate::kept::asked(
                                    Arc::clone(&self.client),
                                    session_id,
                                    rest.to_owned(),
                                    kept_tx.clone(),
                                ));
                                continue;
                            }
                            Some(name @ ":programs") => {
                                use oath_protocol::program_words::{OfPrograms, of_programs};
                                let client = Arc::clone(&self.client);
                                match of_programs(&programs.0, rest, name) {
                                    Err(why) => renderer.line(&format!("({why})")),
                                    Ok(OfPrograms::List) => {
                                        // Read as `:status` is.
                                        quiet_caught_up += 1;
                                        let shown = overlay_tx.clone();
                                        tokio::spawn(async move {
                                            let lines = program_tasks(&client, session_id).await;
                                            let _ =
                                                shown.send(("programs".to_owned(), lines)).await;
                                        });
                                    }
                                    Ok(asked) => {
                                        let said = said_tx.clone();
                                        tokio::spawn(async move {
                                            let lines = ask_of_program(&client, asked).await;
                                            let _ = said.send(lines).await;
                                        });
                                    }
                                }
                                continue;
                            }
                            Some(":proposals") => {
                                let asked = match oath_protocol::proposal_words::read(rest) {
                                    Ok(asked) => asked,
                                    Err(how) => {
                                        renderer.line(&format!("({how})"));
                                        continue;
                                    }
                                };
                                self.ask_of_proposals(
                                    session_id,
                                    asked,
                                    &proposals_printed,
                                    &said_tx,
                                );
                                continue;
                            }
                            Some(":browser") => {
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                let until = watched.subscribe();
                                tokio::spawn(async move {
                                    let lines = browser(&client, session_id, until).await;
                                    let _ = said.send(lines).await;
                                });
                                continue;
                            }
                            Some(name @ (":status" | ":usage")) => {
                                // A read of the session as it is now: an
                                // attach that replays nothing and keeps
                                // this connection's position.
                                quiet_caught_up += 1;
                                let client = Arc::clone(&self.client);
                                let shown = overlay_tx.clone();
                                let usage = name == ":usage";
                                tokio::spawn(async move {
                                    let lines = state_lines(&client, session_id, usage).await;
                                    let title = if usage { "usage" } else { "status" };
                                    let _ = shown.send((title.to_owned(), lines)).await;
                                });
                                continue;
                            }
                            Some(":context") => {
                                let client = Arc::clone(&self.client);
                                let shown = overlay_tx.clone();
                                tokio::spawn(async move {
                                    let lines = context_lines(&client, session_id).await;
                                    let _ = shown.send(("context".to_owned(), lines)).await;
                                });
                                continue;
                            }
                            Some(":pin") if rest.is_empty() => {
                                // The models a pin can route to, as the
                                // host lists them, the session's pin read
                                // from a snapshot as `:status` reads it:
                                // an attach that replays nothing.
                                quiet_caught_up += 1;
                                let client = Arc::clone(&self.client);
                                let offered = choices_tx.clone();
                                tokio::spawn(async move {
                                    let read = pinnable_models(&client, session_id).await;
                                    let _ = offered.send(read).await;
                                });
                                continue;
                            }
                            Some(":reasoning") if rest.is_empty() => {
                                // The level the session's turns prefer, read
                                // from a snapshot as `:status` reads it: an
                                // attach that replays nothing.
                                quiet_caught_up += 1;
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                tokio::spawn(async move {
                                    let lines = reasoning_now(&client, session_id).await;
                                    let _ = said.send(lines).await;
                                });
                                continue;
                            }
                            Some(":reasoning") => {
                                // `default` returns the session to the
                                // host's level; a word that names no level
                                // sends nothing.
                                let level = match reasoning_named(rest) {
                                    Ok(level) => level,
                                    Err(said) => {
                                        renderer.line(&said);
                                        continue;
                                    }
                                };
                                let request = Request::SessionSetReasoning(
                                    oath_protocol::command::SessionSetReasoningParams {
                                        session_id,
                                        level,
                                    },
                                );
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                let heading = heading_tx.clone();
                                quiet_caught_up += 1;
                                tokio::spawn(async move {
                                    let lines = session_act(&client, request).await;
                                    let _ = said.send(lines).await;
                                    if let Some(read) = heading_now(&client, session_id).await {
                                        let _ = heading.send(read).await;
                                    }
                                });
                                continue;
                            }
                            Some(":speed") => {
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                let request = match (rest.is_empty(), speed_named(rest)) {
                                    (true, _) => None,
                                    (false, Ok(speed)) => Some(Request::SessionSetSpeed(
                                        oath_protocol::command::SessionSetSpeedParams {
                                            session_id,
                                            speed,
                                        },
                                    )),
                                    (false, Err(why)) => {
                                        renderer.line(&why);
                                        continue;
                                    }
                                };
                                quiet_caught_up += u32::from(request.is_none());
                                tokio::spawn(async move {
                                    let lines = match request {
                                        Some(request) => session_act(&client, request).await,
                                        None => speed_now(&client, session_id).await,
                                    };
                                    let _ = said.send(lines).await;
                                });
                                continue;
                            }
                            // What the session is called, with nothing after it, and
                            // otherwise what its person calls it from now on.
                            Some(":title") if rest.is_empty() => {
                                quiet_caught_up += 1;
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                tokio::spawn(async move {
                                    let lines = title_now(&client, session_id).await;
                                    let _ = said.send(lines).await;
                                });
                                continue;
                            }
                            Some(name @ (":title" | ":fork" | ":archive")) => {
                                let request = match name {
                                    ":title" => Request::SessionSetTitle(
                                        oath_protocol::command::SessionSetTitleParams {
                                            session_id,
                                            title: (!rest.eq_ignore_ascii_case("default"))
                                                .then(|| rest.to_owned()),
                                        },
                                    ),
                                    ":fork" => Request::SessionFork(
                                        oath_protocol::command::SessionForkParams { session_id },
                                    ),
                                    _ => Request::SessionArchive(
                                        oath_protocol::command::SessionArchiveParams { session_id },
                                    ),
                                };
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                tokio::spawn(async move {
                                    let lines = session_act(&client, request).await;
                                    let _ = said.send(lines).await;
                                });
                                continue;
                            }
                            Some(name @ (":pause" | ":pin" | ":unpin")) => {
                                let request = match name {
                                    ":pause" => Request::SessionPause(
                                        oath_protocol::command::SessionPauseParams { session_id },
                                    ),
                                    ":unpin" => Request::SessionUnpinRoute(
                                        oath_protocol::command::SessionUnpinRouteParams {
                                            session_id,
                                        },
                                    ),
                                    // A name the host has not recorded is
                                    // its to refuse, in its words.
                                    _ => Request::SessionPinRoute(
                                        oath_protocol::command::SessionPinRouteParams {
                                            session_id,
                                            target: oath_protocol::dto::RouteTarget::Model {
                                                name: rest.to_owned(),
                                            },
                                        },
                                    ),
                                };
                                let client = Arc::clone(&self.client);
                                let said = said_tx.clone();
                                let heading = heading_tx.clone();
                                quiet_caught_up += 1;
                                tokio::spawn(async move {
                                    let lines = session_act(&client, request).await;
                                    let _ = said.send(lines).await;
                                    if let Some(read) = heading_now(&client, session_id).await {
                                        let _ = heading.send(read).await;
                                    }
                                });
                                continue;
                            }
                            _ => {}
                        }
                        // The agent's question, which its person would rather not answer.
                        if let Some(question_id) = declined_question(&line, &questions) {
                            let client = Arc::clone(&self.client);
                            let said = said_tx.clone();
                            tokio::spawn(async move {
                                let declines =
                                    oath_protocol::command::QuestionDeclineParams { question_id };
                                // What came of it is an event's to say.
                                let lines = match client
                                    .call(Request::QuestionDecline(declines))
                                    .await
                                {
                                    Ok(_) => Vec::new(),
                                    Err(error) => vec![format!("(refused: {error})")],
                                };
                                let _ = said.send(lines).await;
                            });
                            continue;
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
                                renderer.line(
                                    "(no question of your agent's waits, and no call for a sign-in)",
                                );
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
                                // A plan the host refuses is asked for
                                // again for its own bound after a turn
                                // ended: the host waits for the turn's span to
                                // close before it answers, so this asks again
                                // only where that may still be the refusal.
                                let retry_until = turn_ended
                                    .map(|ended| ended + oath_core::restore::SPAN_CLOSE_WAIT);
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
                        // The person's cancel of the running turn, which
                        // the full-screen client's Ctrl-C sends, never a
                        // prompt. Asked before the next line is read, so a
                        // `:quit` after it leaves only once the host has it.
                        if line == ":cancel" {
                            for said in cancel(&self.client, session_id).await {
                                renderer.line(&said);
                            }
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
                        // A command whose words none of the above read is
                        // refused, never sent as a prompt.
                        if let Some(command) = command
                            && !command.name.starts_with('/')
                        {
                            renderer.line(&misread(command));
                            continue;
                        }
                        if giving.offers(&line, folder.as_deref().map(Path::new), renderer) {
                            continue;
                        }
                        to_send = giving.message(line);
                        if to_send.is_none() {
                            renderer.line(ONCE_ATTACHED);
                        }
                    }
                    None => {
                        // End of input is a person leaving, not a session
                        // ending. Closing a client does not cancel a session,
                        // makes detaching a subscription change.
                        input_open = false;
                        // Nobody is there to answer what a file needs.
                        if let Typed::Message(line) = giving.typed("", renderer) {
                            to_send = giving.message(line);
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
    client: &Arc<Client>,
    folder: &str,
    input: &mut tokio::io::BufReader<I>,
    renderer: &mut R,
) -> Result<Option<FirstPrompt>, ShellError>
where
    I: tokio::io::AsyncRead + Unpin + Send,
    R: Renderer,
{
    first_prompt_from(client, folder, &mut ReadLines(input), renderer).await
}

/// [`first_prompt`], its input any [`LineSource`]: the full-screen
/// client's input box as well as a stream of lines.
///
/// # Errors
///
/// [`ShellError::Input`] when the input cannot be read.
pub async fn first_prompt_from<S, R>(
    client: &Arc<Client>,
    folder: &str,
    input: &mut S,
    renderer: &mut R,
) -> Result<Option<FirstPrompt>, ShellError>
where
    S: LineSource,
    R: Renderer,
{
    // The files the person gives with it: told what each is at once, and given to the session
    // once their prompt has made it.
    let mut giving = crate::giving::Giving::default();
    let (given_tx, mut given_rx) = tokio::sync::mpsc::channel::<crate::giving::Answered>(8);
    let (wanted_tx, mut wanted_rx) =
        tokio::sync::mpsc::channel::<Result<Vec<crate::giving::Wanted>, String>>(8);
    let mut open = true;
    loop {
        if let Some(text) = giving.waited(renderer) {
            return Ok(Some(FirstPrompt {
                text,
                files: giving.wanted(),
            }));
        }
        if !open && !giving.holds() {
            return Ok(None);
        }
        let line = tokio::select! {
            Some(wanted) = wanted_rx.recv() => {
                giving.came(wanted, renderer);
                giving.go_on(client, None, &given_tx);
                continue;
            }
            Some(answered) = given_rx.recv() => {
                giving.answered(answered, renderer);
                if !open {
                    // Nobody is there to answer what it needs.
                    giving.typed("", renderer);
                }
                giving.go_on(client, None, &given_tx);
                continue;
            }
            line = input.next_line(), if open => line?,
        };
        let Some(line) = line else {
            open = false;
            if let Typed::Message(text) = giving.typed("", renderer)
                && let Some(text) = giving.message(text)
            {
                return Ok(Some(FirstPrompt {
                    text,
                    files: giving.wanted(),
                }));
            }
            continue;
        };
        let (line, sure) = match giving.typed(&line, renderer) {
            Typed::Line => (line, false),
            Typed::Answer => {
                giving.go_on(client, None, &given_tx);
                continue;
            }
            Typed::Message(line) => (line, true),
        };
        let line = line.trim();
        let command = oath_protocol::client_commands::named(line);
        let rest = command.map_or("", |command| after_name(command, line));
        match command.map(|command| command.name) {
            _ if line.is_empty() => {}
            Some(":quit") => return Ok(None),
            Some(":help") => {
                for said in help_lines() {
                    renderer.line(&said);
                }
            }
            Some(":sessions") => {
                for said in folder_sessions(client, Some(folder), None).await {
                    renderer.line(&said);
                }
            }
            Some(":attach") => attach(&mut giving, rest, Some(folder), &wanted_tx),
            Some(":detach") => giving.leave(rest, renderer),
            _ if line.starts_with(':') => renderer.line(NO_SESSION_YET),
            _ if !sure && giving.offers(line, Some(Path::new(folder)), renderer) => {}
            _ => match giving.message(line.to_owned()) {
                Some(text) => {
                    return Ok(Some(FirstPrompt {
                        text,
                        files: giving.wanted(),
                    }));
                }
                None => renderer.line(ONCE_ATTACHED),
            },
        }
    }
}

/// What is said of a message typed before a file it goes with is answered.
const ONCE_ATTACHED: &str = "(sent once your files are attached)";

/// Find what `:attach` with `rest` after it gives, in a session of `folder`, away from the
/// screen: what is found comes on `wanted`.
fn attach(
    giving: &mut crate::giving::Giving,
    rest: &str,
    folder: Option<&str>,
    wanted: &tokio::sync::mpsc::Sender<Result<Vec<crate::giving::Wanted>, String>>,
) {
    giving.expect();
    let (rest, wanted) = (rest.to_owned(), wanted.clone());
    let folder = folder.map(std::path::PathBuf::from);
    tokio::spawn(async move {
        let found = crate::giving::wanted(&rest, folder.as_deref()).await;
        let _ = wanted.send(found).await;
    });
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
    let (sessions, more) = match listed {
        Ok(Response::SessionList(result)) => (result.sessions, result.next_cursor.is_some()),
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
    if more {
        lines.push("  and more: `oath session list --limit 500` lists them".to_owned());
    }
    lines
}

/// How words a person typed are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Saying {
    /// To the turn at work, at once where `now`; a prompt, where none is.
    ToTurn { now: bool },
    /// As a prompt, once the turn at work has ended.
    Next,
}

/// The words of `line` and how they are sent, as `:next` or `:now` has it or,
/// where neither does, as a line alone is: a prompt where lines are taken
/// `one_by_one`, and to the turn at work otherwise.
fn saying(line: &str, one_by_one: bool) -> Result<(String, Saying), String> {
    let (words, saying) = match oath_protocol::client_commands::named(line) {
        Some(command) if command.name == ":next" => (after_name(command, line), Saying::Next),
        Some(command) if command.name == ":now" => {
            (after_name(command, line), Saying::ToTurn { now: true })
        }
        _ if one_by_one => return Ok((line.to_owned(), Saying::Next)),
        _ => return Ok((line.to_owned(), Saying::ToTurn { now: false })),
    };
    if words.is_empty() {
        let name = if saying == Saying::Next {
            ":next"
        } else {
            ":now"
        };
        return Err(format!("(say what: `{name} <words>`)"));
    }
    Ok((words.to_owned(), saying))
}

/// Send `line` to the session as `saying` has it, from its own task so the
/// session keeps rendering while the turn runs, its answer told on `sent`:
/// an MCP prompt the person invokes when it reads as one, with their words
/// after `--`, and nothing sent, saying why, for one that cannot be read.
fn send_prompt(
    client: &Arc<Client>,
    session_id: SessionId,
    line: String,
    saying: Saying,
    files: Vec<crate::giving::HeldFile>,
    sent: &tokio::sync::mpsc::Sender<Sent>,
) -> Result<(), (String, Vec<crate::giving::HeldFile>)> {
    let (text, integration_prompt) = match oath_protocol::prompt_command::parse(&line) {
        Some(Ok((invoked, words))) => (words, Some(invoked)),
        Some(Err(why)) => return Err((why, files)),
        None => (line, None),
    };
    let client = Arc::clone(client);
    let sent = sent.clone();
    tokio::spawn(async move {
        let said = match saying {
            Saying::ToTurn { now } => client
                .call(Request::SessionSay(SessionSayParams {
                    session_id,
                    text: text.clone(),
                    attachments: crate::giving::attachments(&files),
                    integration_prompt: integration_prompt.clone(),
                    now,
                }))
                .await
                .map(|said| {
                    !matches!(said, Response::SessionSay(said) if said.said_to == SaidTo::Nobody)
                }),
            Saying::Next => Ok(false),
        };
        let call = match said {
            Ok(true) => Ok(()),
            Err(error) if !error.is_unknown_method() => Err(error),
            // No turn is at work to hear it, or the host is older than turns
            // that hear anything: it waits for the one that works to end.
            _ => client
                .call(Request::SessionPrompt(SessionPromptParams {
                    session_id,
                    text,
                    attachments: crate::giving::attachments(&files),
                    integration_prompt,
                    // The person watches it here, and can stop it.
                    intent: Some(oath_protocol::dto::TurnIntent::Interactive),
                }))
                .await
                .map(|_| ()),
        };
        let _ = sent
            .send(match call {
                Ok(()) => Sent::default(),
                Err(error) => Sent {
                    said: Some(format!("(the prompt was refused: {error})")),
                    unused: files,
                },
            })
            .await;
    });
    Ok(())
}

/// What came of a prompt or an answer sent: a line to say of it, and the files that went with
/// one the host refused, the next message's again.
#[derive(Default)]
struct Sent {
    said: Option<String>,
    unused: Vec<crate::giving::HeldFile>,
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
pub(crate) fn recap_lines(
    frames: &[EventFrame],
    root_agent: Option<oath_core::ids::AgentId>,
) -> Vec<String> {
    let mut lines: Vec<String> = recap_frames(frames, root_agent)
        .into_iter()
        .flat_map(|frame| {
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

/// The frames of a session's last exchange among those replayed before it
/// was caught up: its latest prompt, and the answers its root agent gave
/// after it; none for a session with no prompt.
pub(crate) fn recap_frames(
    frames: &[EventFrame],
    root_agent: Option<oath_core::ids::AgentId>,
) -> Vec<&EventFrame> {
    let Some(start) = frames
        .iter()
        .rposition(|frame| frame.event.as_str() == "session.user_message.received")
    else {
        return Vec::new();
    };
    frames[start..]
        .iter()
        .enumerate()
        .filter(|(at, frame)| {
            *at == 0
                || frame.event == PublicEvent::TurnMessageReceived
                || (frame.event.as_str() == "session.assistant_message.completed"
                    && frame.agent_id.is_none_or(|agent| Some(agent) == root_agent))
        })
        .map(|(_, frame)| frame)
        .collect()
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

impl Shell {
    /// Ask the host of the changes of their settings a person's agents proposed, or answer one, and
    /// say what came of it.
    fn ask_of_proposals(
        &self,
        session_id: SessionId,
        asked: oath_protocol::proposal_words::OfProposals,
        printed: &oath_protocol::proposal_words::Printed,
        said: &tokio::sync::mpsc::Sender<Vec<String>>,
    ) {
        use oath_protocol::proposal_words::{Way, carry_out};
        let (client, said, printed) = (Arc::clone(&self.client), said.clone(), printed.clone());
        tokio::spawn(async move {
            let lines = carry_out(&client, Some(session_id), asked, &printed, Way::Shell).await;
            let _ = said.send(lines).await;
        });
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
        .call(Request::SessionResume(SessionResumeParams {
            session_id,
            // `:resume`, the person at the shell.
            intent: Some(oath_protocol::dto::TurnIntent::Interactive),
        }))
        .await
    {
        Ok(Response::SessionResume) => Vec::new(),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not resumed: {})", said_by_host(&error))],
    }
}

/// The tasks the session gave agent programs that have not ended, as the shell
/// follows them: each by its identity and its program's name.
#[derive(Debug, Default)]
struct Programs(Vec<(oath_core::ids::ProgramTaskId, String)>);

impl Programs {
    fn is_at(&mut self, snapshot: &oath_protocol::dto::SessionSnapshot) {
        self.0 = snapshot
            .program_tasks
            .iter()
            .filter(|task| task.ended_at.is_none())
            .map(|task| (task.program_task_id, task.program.clone()))
            .collect();
    }

    fn frame(&mut self, frame: &EventFrame) {
        let field = |name: &str| frame.data.get(name).and_then(serde_json::Value::as_str);
        let Some(task) = field("program_task_id").and_then(|id| id.parse().ok()) else {
            return;
        };
        match frame.event.as_str() {
            "program_task.created" if !self.0.iter().any(|(id, _)| *id == task) => {
                self.0
                    .push((task, field("program").unwrap_or("a program").to_owned()));
            }
            "program_task.ended" => self.0.retain(|(id, _)| *id != task),
            _ => {}
        }
    }
}

/// Tell a program something, as the person.
async fn tell(
    client: &Client,
    program_task_id: oath_core::ids::ProgramTaskId,
    words: String,
) -> Vec<String> {
    match client
        .call(Request::ProgramTaskTell(
            oath_protocol::command::ProgramTaskTellParams {
                program_task_id,
                words,
            },
        ))
        .await
    {
        Ok(Response::ProgramTaskTell(told)) => {
            vec![format!(
                "({})",
                oath_protocol::program_words::reached(told.reached)
            )]
        }
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not told: {})", said_by_host(&error))],
    }
}

/// `:browser`: the page the session's agents' browser is watched on, opened in its person's own.
async fn browser(
    client: &Arc<Client>,
    session_id: SessionId,
    over: tokio::sync::watch::Receiver<bool>,
) -> Vec<String> {
    let hosts = oath_watching::Hosts::new(Arc::clone(client), Some(session_id));
    match oath_watching::show(Arc::new(hosts), true, over).await {
        Ok(shown) if shown.opened => vec![
            "(your agent's browser is shown in yours, for as long as this shell is open; if it \
             did not open, open this address, once:)"
                .to_owned(),
            format!("  {}", shown.address),
        ],
        Ok(shown) => vec![
            "(open this address, once, to see your agent's browser; it is shown for as long as \
             this shell is open:)"
                .to_owned(),
            format!("  {}", shown.address),
        ],
        Err(error) => vec![format!("(it could not be shown: {error})")],
    }
}

/// `:programs resume` and `:programs cancel`: a task goes on, or ends.
async fn ask_of_program(
    client: &Client,
    asked: oath_protocol::program_words::OfPrograms,
) -> Vec<String> {
    use oath_protocol::command::{ProgramTaskCancelParams, ProgramTaskResumeParams};
    use oath_protocol::program_words::{OfPrograms, reached};
    let request = match asked {
        OfPrograms::Resume(program_task_id, with) => {
            Request::ProgramTaskResume(ProgramTaskResumeParams {
                program_task_id,
                with: *with,
            })
        }
        OfPrograms::Cancel(program_task_id) => {
            Request::ProgramTaskCancel(ProgramTaskCancelParams { program_task_id })
        }
        OfPrograms::List => return Vec::new(),
    };
    vec![match client.call(request).await {
        Ok(Response::ProgramTaskResume(went)) => format!("({})", reached(went.reached)),
        // That it ended, and how, is told as it does.
        Ok(Response::ProgramTaskCancel(_)) => "(it is stopped)".to_owned(),
        Ok(_) => "(the host answered something else)".to_owned(),
        Err(error) => format!("(not done: {})", said_by_host(&error)),
    }]
}

/// `:programs`: each task the session gave an agent program, and what it is at.
async fn program_tasks(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Ok(Response::SessionAttach(result)) if result.snapshot.program_tasks.is_empty() => {
            vec!["no agent program of this session is at work, paused or unread".to_owned()]
        }
        Ok(Response::SessionAttach(result)) => result
            .snapshot
            .program_tasks
            .iter()
            .flat_map(|task| oath_protocol::program_words::lines(task, crate::render::TYPED))
            .collect(),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("({})", said_by_host(&error))],
    }
}

/// The person's cancel of the session's running turn (`session.cancel`),
/// as `oath session cancel` asks it: what the turn came to arrives as its
/// end.
async fn cancel(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::SessionCancel(SessionCancelParams {
            session_id,
            reason: Some("the person cancelled it from the shell".to_owned()),
            turn_id: None,
            message: None,
        }))
        .await
    {
        Ok(Response::SessionCancel) => vec!["(cancelling the turn)".to_owned()],
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not cancelled: {})", said_by_host(&error))],
    }
}

/// What follows a command's name on `line`: its arguments, trimmed.
fn after_name<'a>(command: &oath_protocol::ClientCommand, line: &'a str) -> &'a str {
    let line = line.trim();
    std::iter::once(command.name)
        .chain(command.aliases.iter().copied())
        .filter(|name| !name.starts_with('/'))
        .find_map(|name| line.strip_prefix(name))
        .unwrap_or("")
        .trim()
}

/// What the shell says of `:` and a letter that names no command: not sent, and
/// where the commands are listed.
fn unknown_command(line: &str) -> String {
    let named = line.split_whitespace().next().unwrap_or(line);
    format!(
        "(no command {}: `:help` lists them; nothing was sent)",
        oath_core::text::reveal(named)
    )
}

/// What the shell says of a command whose words it could not read: how it
/// is written, and nothing sent.
fn misread(command: &oath_protocol::ClientCommand) -> String {
    let typed = if command.arguments.is_empty() {
        command.name.to_owned()
    } else {
        format!("{} {}", command.name, command.arguments)
    };
    format!(
        "(write `{typed}`: {}; nothing was sent)",
        command.help.replace('`', "")
    )
}

/// `:help`'s lines in the line shell: every command it offers, from the
/// one table.
fn help_lines() -> Vec<String> {
    let mut lines = vec!["Commands; a line that is none of them is a prompt:".to_owned()];
    lines.extend(
        oath_protocol::client_commands::help_lines(|command| command.line_shell)
            .into_iter()
            .map(|line| format!("  {line}")),
    );
    lines
}

/// A frame as `:verbose` shows it: its name and its body, on one line,
/// every character no person can see written as its escape.
fn raw_line(frame: &EventFrame) -> String {
    oath_core::text::reveal(&format!(
        "  [{}] {}",
        frame.event.as_str(),
        serde_json::to_string(&frame.data).unwrap_or_default()
    ))
    .into_owned()
}

/// What an `:a` came to: an answer to send, or the lines asking the person
/// once more before a standing rule is made.
enum Answering {
    /// Send this answer to this approval.
    Send(
        oath_core::ids::ApprovalRequestId,
        oath_protocol::dto::ApprovalAnswer,
    ),
    /// Show these lines, sending nothing.
    Confirm(Vec<String>),
}

/// Read `:a [<approval>] <answer> [yes]`: which approval, the oldest
/// waiting where none is named, and which answer. An answer whose reach
/// the host did not give is refused, `deny` excepted, which makes nothing;
/// a `policy` answer, a standing rule, is sent only with `yes`, the lines
/// saying what it would make otherwise. An answer to send is marked sent.
fn approval_answer(
    questions: &mut crate::questions::Questions,
    rest: &str,
) -> Result<Answering, String> {
    use crate::render::{answer_letter, answer_named, answer_word, answerable, reach_words};
    use oath_protocol::dto::ApprovalAnswer;
    let mut words: Vec<&str> = rest.split_whitespace().collect();
    let confirmed = words.last() == Some(&"yes");
    if confirmed {
        words.pop();
    }
    let (written, answer) = match words.as_slice() {
        [answer] => (None, *answer),
        [approval, answer] => (Some(*approval), *answer),
        _ => {
            return Err(
                "write `:a [<approval>] <d|o|t|s|p>`: deny, once, task, session or policy"
                    .to_owned(),
            );
        }
    };
    let answer = answer_named(answer).ok_or_else(|| {
        format!(
            "{} is no answer: d, o, t, s or p",
            oath_core::text::reveal(answer)
        )
    })?;
    let approval = crate::questions::approval_named(questions, written)?;
    let short = oath_core::ids::short_form(&approval);
    let (capability, reach) = questions
        .approval(approval)
        .map(|a| (a.capability.clone(), a.reach.clone()))
        .unwrap_or_default();
    if !answerable(&reach, answer) {
        return Err(format!(
            "the host did not say what {} would allow for approval …{short}; `oath approval \
             resolve {approval}` shows each answer's reach",
            answer_word(answer)
        ));
    }
    if answer == ApprovalAnswer::AllowedPolicy && !confirmed {
        let mut lines = reach
            .iter()
            .filter(|reach| reach.answer == answer)
            .map(|reach| format!("  policy makes {}", reach_words(&capability, reach)))
            .collect::<Vec<_>>();
        lines.push(format!(
            "  (nothing sent yet: `:a {short} {} yes` makes this standing rule)",
            answer_letter(answer)
        ));
        return Ok(Answering::Confirm(lines));
    }
    questions.sent_approval(approval, answer);
    Ok(Answering::Send(approval, answer))
}

/// The person's answer to an approval, through `approval.resolve` on their
/// own connection, and what it made; a standing rule names the command that
/// withdraws it.
async fn resolve(
    client: &Client,
    approval_id: oath_core::ids::ApprovalRequestId,
    answer: oath_protocol::dto::ApprovalAnswer,
) -> Vec<String> {
    use oath_core::ids::short_form;
    match client
        .call(Request::ApprovalResolve(
            oath_protocol::command::ApprovalResolveParams {
                approval_id,
                answer,
            },
        ))
        .await
    {
        Ok(Response::ApprovalResolve(result)) => vec![match result.policy_rule_id {
            Some(rule) => format!(
                "(answered policy: a standing rule for you, …{}; `oath policy withdraw {}` \
                 withdraws it)",
                short_form(&rule),
                short_form(&rule)
            ),
            None => format!(
                "(answered {} for approval …{})",
                crate::render::answer_word(answer),
                short_form(&approval_id)
            ),
        }],
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not answered: {})", said_by_host(&error))],
    }
}

/// Read `:answer <question> <words>`: the waiting question named and the
/// person's words, marked sent. An answer is words for one question,
/// named, never the oldest by default.
fn question_answer(
    questions: &mut crate::questions::Questions,
    rest: &str,
) -> Result<(oath_core::ids::PersonQuestionId, String), String> {
    let (written, words) = rest
        .split_once(char::is_whitespace)
        .map(|(written, words)| (written, words.trim()))
        .unwrap_or((rest, ""));
    if written.is_empty() || words.is_empty() {
        return Err("write `:answer <question> <words>`".to_owned());
    }
    let question = crate::questions::asked_named(questions, written)?;
    questions.sent_asked(question);
    Ok((question, words.to_owned()))
}

/// The person's words for their agent's question, through
/// `question.answer`.
async fn answer(
    client: &Client,
    question_id: oath_core::ids::PersonQuestionId,
    words: String,
    files: Vec<crate::giving::HeldFile>,
) -> Sent {
    let refused = |said: String| Sent {
        said: Some(said),
        unused: files.clone(),
    };
    match client
        .call(Request::QuestionAnswer(
            oath_protocol::command::QuestionAnswerParams {
                question_id,
                answer: words,
                attachments: crate::giving::attachments(&files),
            },
        ))
        .await
    {
        Ok(Response::QuestionAnswer(_)) => Sent {
            said: Some(format!(
                "(answered question …{})",
                oath_core::ids::short_form(&question_id)
            )),
            unused: Vec::new(),
        },
        Ok(_) => refused("(the host answered something else)".to_owned()),
        Err(error) => refused(format!("(not answered: {})", said_by_host(&error))),
    }
}

/// An approval whole, through `approval.inspect`, as `oath approval show`
/// prints it, each answer's reach among it.
async fn inspect_approval(
    client: &Client,
    approval_id: oath_core::ids::ApprovalRequestId,
) -> Vec<String> {
    match client
        .call(Request::ApprovalInspect(
            oath_protocol::command::ApprovalInspectParams { approval_id },
        ))
        .await
    {
        Ok(Response::ApprovalInspect(result)) => crate::render::approval_whole_lines(&result),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not shown: {})", said_by_host(&error))],
    }
}

/// `:status`'s or, with `usage`, `:usage`'s lines, from the session as it
/// is now: a snapshot an attach gives, with no cursor, so nothing is
/// replayed and this connection's delivery keeps its position (the
/// daemon's `attach_position`); and for `:status` the context's fill.
async fn state_lines(client: &Client, session_id: SessionId, usage: bool) -> Vec<String> {
    let snapshot = match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Ok(Response::SessionAttach(result)) => result.snapshot,
        Ok(_) => return vec!["(the host answered something else)".to_owned()],
        Err(error) => return vec![format!("(not read: {})", said_by_host(&error))],
    };
    if usage {
        return oath_protocol::state_words::usage(&snapshot.usage);
    }
    let mut lines = oath_protocol::state_words::status(
        &snapshot,
        crate::render::TYPED,
        (snapshot.session.held.as_ref()).map(crate::render::held_line),
    );
    if let Ok(Response::ContextInspect(result)) = client
        .call(Request::ContextInspect(
            oath_protocol::command::ContextInspectParams {
                session_id,
                turn_id: None,
                manifest_id: None,
            },
        ))
        .await
        && result.budget.context_limit > 0
    {
        lines.push(format!(
            "context   {} of {} tokens, {}%",
            result.budget.spent,
            result.budget.context_limit,
            result.budget.spent.saturating_mul(100) / result.budget.context_limit
        ));
    }
    lines
}

/// `:context`'s lines: the session's latest context budget, through
/// `context.inspect`, as `oath context budget` prints it.
async fn context_lines(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::ContextInspect(
            oath_protocol::command::ContextInspectParams {
                session_id,
                turn_id: None,
                manifest_id: None,
            },
        ))
        .await
    {
        Ok(Response::ContextInspect(result)) => oath_protocol::state_words::budget(&result),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(no context yet: {})", said_by_host(&error))],
    }
}

/// `:pin`'s lines with no model named: the models the host lists as ones
/// a pin can route to, `model.list`, as the editor's model option has
/// them, the one the session is pinned to now marked from a snapshot an
/// attach gives with no cursor, as `:status`'s is. A snapshot that cannot
/// be read marks none; a listing the host refuses says why.
async fn pinnable_models(
    client: &Client,
    session_id: SessionId,
) -> (crate::render::Choices, Vec<String>) {
    let (attached, listed) = tokio::join!(
        client.call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        })),
        client.call(Request::ModelList(
            oath_protocol::command::ModelListParams {}
        )),
    );
    let pinned = match attached {
        Ok(Response::SessionAttach(result)) => result.snapshot.route_pin.map(|pin| pin.target),
        _ => None,
    };
    let none = || crate::render::Choices {
        title: "models".to_owned(),
        items: Vec::new(),
    };
    match listed {
        Ok(Response::ModelList(result)) => (
            crate::render::model_choices(&result.models, pinned.as_ref()),
            crate::render::model_lines(&result.models, pinned.as_ref()),
        ),
        Ok(_) => (
            none(),
            vec!["(the host answered something else)".to_owned()],
        ),
        Err(error) => (
            none(),
            vec![format!("(not listed: {})", said_by_host(&error))],
        ),
    }
}

/// The level `:reasoning <word>` names: one by its word, in either case, or
/// `default`, none, for the host's; otherwise what the shell says instead of
/// sending anything.
fn reasoning_named(word: &str) -> Result<Option<oath_protocol::dto::ReasoningEffort>, String> {
    if word.eq_ignore_ascii_case("default") {
        return Ok(None);
    }
    oath_core::inference::ReasoningIntensity::named(word)
        .map(|level| Some(level.into()))
        .ok_or_else(|| {
            format!(
                "({} is no reasoning level: off, minimal, low, medium, high, xhigh, max, or \
                 default for the host's; nothing was sent)",
                oath_core::text::reveal(word)
            )
        })
}

/// `:reasoning`'s lines with no level named: the level the session's
/// turns prefer, from a snapshot an attach gives with no cursor, as
/// `:status`'s is.
async fn reasoning_now(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Ok(Response::SessionAttach(result)) => {
            crate::render::reasoning_lines(result.snapshot.reasoning.as_ref())
        }
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not read: {})", said_by_host(&error))],
    }
}

/// The speed `word` names, none for each deployment's own.
fn speed_named(word: &str) -> Result<Option<oath_protocol::dto::CallSpeed>, String> {
    if word.eq_ignore_ascii_case("default") {
        return Ok(None);
    }
    oath_core::inference::Speed::named(word)
        .map(|speed| Some(speed.into()))
        .ok_or_else(|| {
            format!(
                "({} is no speed: standard, fast, ultrafast, or default for each deployment's \
                 own; nothing was sent)",
                oath_core::text::reveal(word)
            )
        })
}

/// `:speed`'s lines with no speed named, read as [`reasoning_now`] reads the
/// level.
async fn speed_now(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Ok(Response::SessionAttach(result)) => crate::render::speed_lines(result.snapshot.speed),
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not read: {})", said_by_host(&error))],
    }
}

/// The model the session's route holds and the reasoning level its turns
/// prefer, as a snapshot says them.
#[derive(Debug)]
struct Heading {
    model: Option<String>,
    reasoning: Option<String>,
}

/// Whether `frame` is one after which the header's model and level are
/// read again: a turn's first completed model call, which chose its
/// route, its end, and what its person set of either; `headed` says whether this turn's were read.
fn heading_due(frame: &EventFrame, headed: &mut bool) -> bool {
    match frame.event.as_str() {
        "turn.started" => {
            *headed = false;
            false
        }
        "inference.invocation.completed" if !*headed => {
            *headed = true;
            true
        }
        "turn.completed" => true,
        // Set by its person, in whichever client.
        "session.reasoning.set" | "session.route.pinned" | "session.route.unpinned" => true,
        _ => false,
    }
}

/// The session's model and level, read from a snapshot as `:status` reads
/// it: an attach that replays nothing. `None` where the host does not
/// answer, the header keeping what it had.
async fn heading_now(client: &Client, session_id: SessionId) -> Option<Heading> {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Ok(Response::SessionAttach(result)) => Some(Heading {
            model: result.snapshot.route.map(|route| route.model),
            reasoning: result
                .snapshot
                .reasoning
                .map(|reasoning| reasoning.level.word().to_owned()),
        }),
        _ => None,
    }
}

/// What a session is called, as `:title` says it.
fn titled(title: Option<&str>) -> String {
    match title {
        Some(title) => format!("(called {})", oath_core::text::quoted(title)),
        None => "(nobody has called it anything yet)".to_owned(),
    }
}

/// `:title`'s lines with nothing after it, read as [`reasoning_now`] reads the
/// level.
async fn title_now(client: &Client, session_id: SessionId) -> Vec<String> {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Ok(Response::SessionAttach(result)) => vec![
            titled(result.snapshot.session.title.as_deref()),
            "(`:title <words>` calls it what you say; `:title default` leaves it to its agent)"
                .to_owned(),
        ],
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("(not read: {})", said_by_host(&error))],
    }
}

/// `:pause`, `:pin <model>`, `:unpin` and `:reasoning <level>`: the
/// person's act on their session, and what came of it; the session's
/// frames say the rest.
async fn session_act(client: &Client, request: Request) -> Vec<String> {
    let what = request.method().as_str();
    match client.call(request).await {
        Ok(Response::SessionPause(_)) => vec!["(pausing: `:resume` continues)".to_owned()],
        Ok(Response::SessionPinRoute(result)) => vec![if result.changed {
            "(pinned: the session's routing holds to it)".to_owned()
        } else {
            "(already pinned to it)".to_owned()
        }],
        Ok(Response::SessionUnpinRoute(_)) => {
            vec!["(unpinned: routing chooses again)".to_owned()]
        }
        Ok(Response::SessionSetReasoning(result)) => crate::render::reasoning_set_lines(&result),
        Ok(Response::SessionSetSpeed(result)) => crate::render::speed_set_lines(&result),
        Ok(Response::SessionSetTitle(result)) => vec![titled(result.title.as_deref())],
        Ok(Response::SessionFork(result)) => {
            let id = oath_core::ids::short_form(&result.session.session_id);
            vec![match result.session.called() {
                Some(title) => format!(
                    "(forked as {}; `oath {id}` opens it)",
                    oath_core::text::quoted(title)
                ),
                None => format!("(forked; `oath {id}` opens it)"),
            }]
        }
        Ok(Response::SessionArchive(_)) => vec![
            "(archived: it takes no more prompts and is left out of the lists; `oath session \
             unarchive` with its name brings it back)"
                .to_owned(),
        ],
        Ok(_) => vec!["(the host answered something else)".to_owned()],
        Err(error) => vec![format!("({what} refused: {})", said_by_host(&error))],
    }
}

/// The host's refusal as the shell prints it: revealed, since a refusal
/// may quote a path or a name.
pub(crate) fn said_by_host(error: &ClientError) -> String {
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

/// The question a `:decline` is of: the one it names, or the oldest that waits where it names nothing and
/// no call waits for a sign-in, which it then declines.
fn declined_question(
    line: &str,
    questions: &crate::questions::Questions,
) -> Option<oath_core::ids::PersonQuestionId> {
    use crate::questions::Question;
    let rest = line.strip_prefix(":decline")?;
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim();
    if !rest.is_empty() {
        return rest.parse().ok();
    }
    let signs_in = |question: &Question| matches!(question, Question::SignIn(_));
    if questions.items.iter().any(signs_in) {
        return None;
    }
    questions.items.iter().find_map(|question| match question {
        Question::Asked(asked) => Some(asked.id),
        _ => None,
    })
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

    // Whom `:tell` can speak to is followed as tasks are given and end, each once
    // however it is heard of.
    #[test]
    fn the_programs_a_person_can_tell_are_those_not_ended() {
        use oath_core::ids::ProgramTaskId;
        use oath_protocol::event_name::PublicEvent;
        let (one, two) = (ProgramTaskId::generate(), ProgramTaskId::generate());
        let mut programs = Programs::default();
        for (event, task) in [
            (PublicEvent::ProgramTaskCreated, one),
            (PublicEvent::ProgramTaskCreated, one),
            (PublicEvent::ProgramTaskStarted, one),
            (PublicEvent::ProgramTaskCreated, two),
            (PublicEvent::ProgramTaskPaused, two),
            (PublicEvent::ProgramTaskEnded, one),
        ] {
            programs.frame(&EventFrame {
                protocol: 1,
                cursor: None,
                event,
                session_id: None,
                turn_id: None,
                agent_id: None,
                recorded_at: None,
                data: serde_json::json!({ "program_task_id": task, "program": "agy" }),
            });
        }
        assert_eq!(programs.0, [(two, "agy".to_owned())]);
    }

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

    // The header's model and level are read again after a turn's first
    // completed model call, which chose its route, and at its end, which a
    // fallback may have moved; never after a later call of the same turn.
    #[test]
    fn the_heading_is_read_again_after_a_turns_first_call_and_at_its_end() {
        let at = |event: &str| span_frame(event, serde_json::json!({}));
        let mut headed = false;
        let read: Vec<bool> = [
            "turn.started",
            "inference.invocation.completed",
            "inference.invocation.completed",
            "turn.completed",
            "turn.started",
            "inference.invocation.completed",
        ]
        .into_iter()
        .map(|event| heading_due(&at(event), &mut headed))
        .collect();
        assert_eq!(read, [false, true, false, true, false, true]);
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
            turn.lines[0].contains("changed 3 paths"),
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

    /// The session's questions: two approvals, the older one's reach given
    /// and the newer one's not, their last digits shared, and the agent's
    /// question.
    fn questions() -> crate::questions::Questions {
        use oath_protocol::dto::{ApprovalAnswer as A, ApprovalReach, ReachLifetime};
        let mut questions = crate::questions::Questions::default();
        let given: Vec<ApprovalReach> = [A::Denied, A::AllowedOnce, A::AllowedPolicy]
            .into_iter()
            .map(|answer| ApprovalReach {
                answer,
                lasts: ReachLifetime::of(answer),
                resource: ReachLifetime::of(answer).map(|_| "workspace w".to_owned()),
            })
            .collect();
        for (id, reach) in [
            ("approval_018f2c1e-0000-7000-8000-0000a1b2c3d4", Some(given)),
            ("approval_018f2c1e-0000-7000-8000-0001a1b2c3d4", None),
        ] {
            let mut data = serde_json::json!({
                "approval_id": id, "capability": "process.exec",
                "resource": "workspace w", "reason": "build it",
            });
            if let Some(reach) = reach {
                data["reach"] = serde_json::to_value(reach).unwrap();
            }
            questions.frame(&frame(
                oath_protocol::event_name::PublicEvent::ApprovalRequested,
                data,
            ));
        }
        questions.frame(&frame(
            oath_protocol::event_name::PublicEvent::PersonQuestionAsked,
            serde_json::json!({
                "question_id": "question_018f2c1e-0000-7000-8000-0000e5f6a7b8",
                "question": "which branch?",
            }),
        ));
        questions
    }

    fn frame(event: oath_protocol::event_name::PublicEvent, data: serde_json::Value) -> EventFrame {
        EventFrame {
            protocol: 1,
            cursor: None,
            event,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data,
        }
    }

    // `:a` answers the oldest approval, or the one its digits name, refusing
    // digits two approvals share; an answer whose reach the host did not give
    // is refused, deny excepted; a policy answer is sent only with `yes`, the
    // lines saying what it would make; the same frame twice is one question.
    #[test]
    fn colon_a_answers_the_oldest_or_the_one_named_and_a_policy_only_with_yes() {
        use oath_protocol::dto::ApprovalAnswer as A;
        let older: oath_core::ids::ApprovalRequestId =
            "approval_018f2c1e-0000-7000-8000-0000a1b2c3d4"
                .parse()
                .unwrap();
        let newer: oath_core::ids::ApprovalRequestId =
            "approval_018f2c1e-0000-7000-8000-0001a1b2c3d4"
                .parse()
                .unwrap();
        let mut asked = questions();
        assert!(!asked.frame(&frame(
            oath_protocol::event_name::PublicEvent::ApprovalRequested,
            serde_json::json!({ "approval_id": older.to_string() }),
        )));
        assert_eq!(
            asked.approvals().count(),
            2,
            "the same question twice is one"
        );
        let sent = |result: Result<Answering, String>| match result {
            Ok(Answering::Send(id, answer)) => Some((id, answer)),
            _ => None,
        };
        assert_eq!(
            sent(approval_answer(&mut asked, "o")),
            Some((older, A::AllowedOnce))
        );
        assert!(
            approval_answer(&mut asked, "a1b2c3d4 o").is_err(),
            "two end so"
        );
        assert!(
            approval_answer(&mut asked, "0001a1b2c3d4 o").is_err(),
            "no reach given"
        );
        assert_eq!(
            sent(approval_answer(&mut asked, "0001a1b2c3d4 d")),
            Some((newer, A::Denied))
        );
        match approval_answer(&mut asked, "p") {
            Ok(Answering::Confirm(lines)) => {
                assert!(
                    lines.iter().any(|l| l.contains("a standing rule for you")),
                    "{lines:?}"
                );
                assert!(
                    lines.iter().any(|l| l.contains("p yes` makes")),
                    "{lines:?}"
                );
            }
            _ => panic!("a policy answer without yes is asked again"),
        }
        assert_eq!(
            sent(approval_answer(&mut asked, "p yes")),
            Some((older, A::AllowedPolicy))
        );
        for refused in ["", "o t s", "x", "0000a1b2c3d4"] {
            assert!(approval_answer(&mut asked, refused).is_err(), "{refused}");
        }
        assert!(
            question_answer(&mut asked, "e5f6a7b8").is_err(),
            "words alone answer"
        );
        assert!(question_answer(&mut asked, "").is_err());
        assert_eq!(
            question_answer(&mut asked, "e5f6a7b8 the release branch")
                .unwrap()
                .1,
            "the release branch"
        );
        let mut none = crate::questions::Questions::default();
        assert!(
            approval_answer(&mut none, "o").is_err(),
            "no approval waits"
        );
    }

    // `:verbose` shows a frame raw, every character no person can see written
    // as its escape.
    #[test]
    fn a_raw_frame_is_shown_with_its_controls_as_escapes() {
        let raw = raw_line(&frame(
            oath_protocol::event_name::PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": { "text": "done\u{1b}[2J\u{202e}" } }),
        ));
        assert!(
            raw.starts_with("  [session.assistant_message.completed] {"),
            "{raw}"
        );
        assert!(
            !raw.contains('\u{1b}') && !raw.contains('\u{202e}'),
            "{raw}"
        );
    }

    /// A sink the line shell's renderer writes to, each write handed on as
    /// it is made.
    struct Written(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);

    impl std::io::Write for Written {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What the line shell prints, as lines, for `typed` against a host
    /// whose snapshot is pinned to `pin` and whose `model.list` answers
    /// `listed`, read until a line holding `until` is printed; then its
    /// input ends and it leaves.
    async fn line_shell_prints(
        typed: &str,
        pin: Option<oath_protocol::dto::RouteTarget>,
        listed: crate::test_host::Answer,
        until: &str,
    ) -> Vec<String> {
        use tokio::io::AsyncWriteExt as _;
        let mut snapshot = crate::test_host::snapshot();
        snapshot.route_pin = pin.map(|target| oath_protocol::dto::RoutePinSummary {
            target,
            set_by: oath_core::principal::LOCAL_USER,
            set_at: oath_core::time::Timestamp::UNIX_EPOCH,
        });
        let (_host, client, events) = crate::test_host::serve(move |method| match method {
            oath_protocol::Method::SessionAttach => {
                Some(crate::test_host::attached(snapshot.clone()))
            }
            oath_protocol::Method::ModelList => Some(listed.clone()),
            _ => None,
        })
        .await;
        let (mut keyboard, input) = tokio::io::duplex(1024);
        let (written, mut printed_rx) = tokio::sync::mpsc::unbounded_channel();
        let shell = Shell::new(client, crate::test_host::SESSION.parse().unwrap());
        let running = tokio::spawn(async move {
            let mut renderer = crate::render::LineRenderer::new(Written(written));
            shell.run(events, input, &mut renderer, None).await
        });
        keyboard
            .write_all(format!("{typed}\n").as_bytes())
            .await
            .unwrap();
        let mut printed = String::new();
        while !printed.contains(until) {
            let bytes = tokio::time::timeout(std::time::Duration::from_secs(30), printed_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{until:?} was not printed:\n{printed}"))
                .expect("the shell is still running");
            printed.push_str(&String::from_utf8(bytes).unwrap());
        }
        drop(keyboard);
        running.await.unwrap().unwrap();
        printed.lines().map(str::to_owned).collect()
    }

    fn model(name: &str, family: &str, version: &str) -> oath_protocol::command::ModelEntry {
        oath_protocol::command::ModelEntry {
            reasoning: Vec::new(),
            speeds: Vec::new(),
            providers: Vec::new(),
            name: name.to_owned(),
            family: family.to_owned(),
            version: version.to_owned(),
        }
    }

    fn listed(models: Vec<oath_protocol::command::ModelEntry>) -> crate::test_host::Answer {
        Ok(Response::ModelList(
            oath_protocol::command::ModelListResult {
                default_reasoning: None,
                models,
            },
        ))
    }

    /// What the line shell prints for `typed`, read until `until`, against
    /// a host whose snapshot's reasoning is `now` and which answers a level
    /// set with `set`.
    async fn reasoning_prints(
        typed: &str,
        now: Option<oath_protocol::dto::ReasoningSummary>,
        set: oath_protocol::command::SessionSetReasoningResult,
        until: &str,
    ) -> Vec<String> {
        use tokio::io::AsyncWriteExt as _;
        let mut snapshot = crate::test_host::snapshot();
        snapshot.reasoning = now;
        let (_host, client, events) = crate::test_host::serve(move |method| match method {
            oath_protocol::Method::SessionAttach => {
                Some(crate::test_host::attached(snapshot.clone()))
            }
            oath_protocol::Method::SessionSetReasoning => {
                Some(Ok(Response::SessionSetReasoning(set.clone())))
            }
            _ => None,
        })
        .await;
        let (mut keyboard, input) = tokio::io::duplex(1024);
        let (written, mut printed_rx) = tokio::sync::mpsc::unbounded_channel();
        let shell = Shell::new(client, crate::test_host::SESSION.parse().unwrap());
        let running = tokio::spawn(async move {
            let mut renderer = crate::render::LineRenderer::new(Written(written));
            shell.run(events, input, &mut renderer, None).await
        });
        keyboard
            .write_all(format!("{typed}\n").as_bytes())
            .await
            .unwrap();
        let mut printed = String::new();
        while !printed.contains(until) {
            let bytes = tokio::time::timeout(std::time::Duration::from_secs(30), printed_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{until:?} was not printed:\n{printed}"))
                .expect("the shell is still running");
            printed.push_str(&String::from_utf8(bytes).unwrap());
        }
        drop(keyboard);
        running.await.unwrap().unwrap();
        printed.lines().map(str::to_owned).collect()
    }

    fn own(level: oath_protocol::dto::ReasoningEffort) -> oath_protocol::dto::ReasoningSummary {
        oath_protocol::dto::ReasoningSummary {
            level,
            source: oath_protocol::dto::ReasoningSource::Session,
            set_by: Some(oath_core::principal::LOCAL_USER),
            set_at: Some(oath_core::time::Timestamp::UNIX_EPOCH),
        }
    }

    // A level is named by its word in either case, `default` names the host's,
    // and any other word is no level.
    #[test]
    fn a_reasoning_level_is_its_word_in_either_case_or_default_and_nothing_else() {
        use oath_protocol::dto::ReasoningEffort;
        assert_eq!(reasoning_named("high"), Ok(Some(ReasoningEffort::High)));
        assert_eq!(reasoning_named("XHIGH"), Ok(Some(ReasoningEffort::Xhigh)));
        assert_eq!(reasoning_named("Off"), Ok(Some(ReasoningEffort::Off)));
        assert_eq!(reasoning_named("default"), Ok(None));
        assert_eq!(reasoning_named("DEFAULT"), Ok(None));
        for nothing in ["med", "none", "hi", "\u{1b}[2J"] {
            let said = reasoning_named(nothing).unwrap_err();
            assert!(said.contains("nothing was sent"), "{said}");
            assert!(!said.contains('\u{1b}'), "{said}");
        }
    }

    // `:reasoning <level>` sets the session's level and says what it now is,
    // from the next model call; `:effort` is another spelling of it; the same
    // level again says so.
    #[tokio::test]
    async fn reasoning_with_a_level_sets_it_and_says_what_the_session_now_prefers() {
        use oath_protocol::command::SessionSetReasoningResult;
        use oath_protocol::dto::ReasoningEffort;
        let printed = reasoning_prints(
            ":reasoning high",
            None,
            SessionSetReasoningResult {
                reasoning: Some(own(ReasoningEffort::High)),
                changed: true,
            },
            "(reasoning:",
        )
        .await;
        assert!(
            printed
                .iter()
                .any(|line| line == "(reasoning: high, this session's, from the next model call)"),
            "{printed:?}"
        );
        let printed = reasoning_prints(
            ":effort low",
            None,
            SessionSetReasoningResult {
                reasoning: Some(own(ReasoningEffort::Low)),
                changed: false,
            },
            "(reasoning was",
        )
        .await;
        assert!(
            printed
                .iter()
                .any(|line| line == "(reasoning was already low, this session's)"),
            "{printed:?}"
        );
    }

    // `:reasoning` alone reads the level the session's turns prefer from its
    // snapshot, and says how to change it; a word naming no level sends
    // nothing.
    #[tokio::test]
    async fn reasoning_alone_says_the_level_now_and_a_word_naming_none_sends_nothing() {
        use oath_protocol::command::SessionSetReasoningResult;
        use oath_protocol::dto::{ReasoningEffort, ReasoningSummary};
        let unused = SessionSetReasoningResult {
            reasoning: None,
            changed: true,
        };
        let printed = reasoning_prints(
            ":reasoning",
            ReasoningSummary::in_effect(
                None,
                Some(oath_core::inference::ReasoningIntensity::Medium),
            ),
            unused.clone(),
            "`:reasoning default`",
        )
        .await;
        assert!(
            printed
                .iter()
                .any(|line| line.contains("Reasoning: medium, the host's default.")),
            "{printed:?}"
        );
        let printed = reasoning_prints(
            ":effort",
            Some(own(ReasoningEffort::Max)),
            unused.clone(),
            "`:reasoning default`",
        )
        .await;
        assert!(
            printed
                .iter()
                .any(|line| line.contains("Reasoning: max, this session's.")),
            "{printed:?}"
        );
        let printed = reasoning_prints(":reasoning medum", None, unused, "nothing was sent").await;
        assert!(
            !printed.iter().any(|line| line.starts_with("(reasoning")),
            "{printed:?}"
        );
    }

    // `:pin` with no model named lists the models the host's `model.list` gives
    // a pin, each with its family and version, the one the session's snapshot
    // is pinned to marked, and how to pin; the list is the host's, never a file
    // the shell reads.
    #[tokio::test]
    async fn pin_alone_lists_the_models_the_host_gives_a_pin_marking_the_one_pinned_now() {
        let printed = line_shell_prints(
            ":pin",
            Some(oath_protocol::dto::RouteTarget::Model {
                name: "box".to_owned(),
            }),
            listed(vec![
                model("box", "llama", "3.1"),
                model("local-qwen", "qwen", "3"),
            ]),
            "lets routing choose again",
        )
        .await;
        let heading = printed
            .iter()
            .position(|line| line == "Models a session can be pinned to:")
            .unwrap_or_else(|| panic!("{printed:#?}"));
        assert_eq!(
            printed[heading..],
            [
                "Models a session can be pinned to:",
                "* box         llama 3.1, pinned now",
                "  local-qwen  qwen 3",
                "`:pin <name>` holds this session to it; `:unpin` lets routing choose again",
            ],
            "{printed:#?}"
        );
        assert!(
            !printed.iter().any(|line| line.contains("name the model")),
            "{printed:#?}"
        );
    }

    // `:pin` alone against a host that lists no model says so plainly, offering
    // nothing to pin; and a listing the host refuses says why, in its words, as
    // the shell's other refusals do.
    #[tokio::test]
    async fn pin_alone_says_so_when_the_host_lists_no_model_and_why_when_it_refuses() {
        let printed = line_shell_prints(":pin", None, listed(Vec::new()), "lists no model").await;
        assert!(
            printed.iter().any(|line| line
                == "(the host lists no model a session can be pinned to: `models.toml` declares \
                    the models it routes to)"),
            "{printed:#?}"
        );
        assert!(
            !printed
                .iter()
                .any(|line| line.starts_with("Models") || line.contains("holds this session")),
            "{printed:#?}"
        );

        // A host older than `model.list`.
        let refused = oath_protocol::error::ProtocolError::new(
            oath_protocol::ProtocolErrorCode::UnknownMethod,
            "the host has no method model.list",
        );
        let printed = line_shell_prints(":pin", None, Err(refused), "(not listed: ").await;
        let said = printed
            .iter()
            .find(|line| line.starts_with("(not listed: "))
            .unwrap();
        assert!(
            said.ends_with("the host has no method model.list)"),
            "{printed:#?}"
        );
    }

    // A line is said to the turn at work, at once with `:now`, and is a prompt where nobody works,
    // where the host knows no other way, where `:next` keeps it, and where lines are taken one by
    // one.
    #[tokio::test]
    async fn a_line_is_said_to_the_turn_at_work_and_is_a_prompt_otherwise() {
        use oath_protocol::Method;
        use oath_protocol::command::SessionSayResult;
        use tokio::io::AsyncWriteExt as _;
        for (one_by_one, answers, typed, sent) in [
            (
                false,
                Some(SaidTo::Turn),
                "and its docs",
                &["session.say false and its docs"][..],
            ),
            (
                false,
                Some(SaidTo::Turn),
                ":now stop",
                &["session.say true stop"],
            ),
            (
                false,
                Some(SaidTo::Turn),
                ":next then this",
                &["session.prompt then this"],
            ),
            (
                false,
                Some(SaidTo::Nobody),
                "hello",
                &["session.say false hello", "session.prompt hello"],
            ),
            (
                false,
                None,
                "hello",
                &["session.say false hello", "session.prompt hello"],
            ),
            (true, Some(SaidTo::Turn), "one", &["session.prompt one"]),
        ] {
            let (seen, mut calls) = tokio::sync::mpsc::unbounded_channel();
            let (_host, client, events) =
                crate::test_host::serve_reading(move |method, params| match method {
                    Method::SessionAttach => {
                        Some(crate::test_host::attached(crate::test_host::snapshot()))
                    }
                    Method::SessionSay => {
                        let words = params["text"].as_str().unwrap();
                        let now = params["now"] == true;
                        seen.send(format!("session.say {now} {words}")).unwrap();
                        Some(match answers {
                            Some(said_to) => Ok(Response::SessionSay(SessionSayResult {
                                said_to,
                                cursor: None,
                            })),
                            None => Err(oath_protocol::error::ProtocolError::new(
                                oath_protocol::ProtocolErrorCode::UnknownMethod,
                                "the host has no method session.say",
                            )),
                        })
                    }
                    Method::SessionPrompt => {
                        let words = params["text"].as_str().unwrap();
                        seen.send(format!("session.prompt {words}")).unwrap();
                        Some(Ok(Response::SessionPrompt(
                            oath_protocol::command::SessionPromptResult {
                                cursor: EventCursor::BEGINNING,
                            },
                        )))
                    }
                    _ => None,
                })
                .await;
            let (mut keyboard, input) = tokio::io::duplex(1024);
            let (written, _printed) = tokio::sync::mpsc::unbounded_channel();
            let shell = Shell::new(client, crate::test_host::SESSION.parse().unwrap())
                .taking_lines_one_by_one(one_by_one);
            let running = tokio::spawn(async move {
                let mut renderer = crate::render::LineRenderer::new(Written(written));
                shell.run(events, input, &mut renderer, None).await
            });
            keyboard
                .write_all(format!("{typed}\n").as_bytes())
                .await
                .unwrap();
            for wanted in sent {
                let wait = std::time::Duration::from_secs(30);
                let call = tokio::time::timeout(wait, calls.recv()).await.unwrap();
                assert_eq!(call.as_deref(), Some(*wanted), "{typed}");
            }
            drop(keyboard);
            running.await.unwrap().unwrap();
            assert!(calls.try_recv().is_err(), "{typed}: nothing else was sent");
        }
    }

    // A file given in the line shell is handed to the host by where it is, asked about, and
    // goes with the next message, which waits for it; one refused gives the message back.
    #[tokio::test]
    async fn a_file_is_given_with_the_message_that_follows_it() {
        use oath_protocol::Method;
        use oath_protocol::command::SessionGiveFileResult as Gave;
        use tokio::io::AsyncWriteExt as _;
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let (_host, client, events) =
            crate::test_host::serve_reading(move |method, params| match method {
                Method::SessionAttach => {
                    Some(crate::test_host::attached(crate::test_host::snapshot()))
                }
                Method::SessionGiveFile => {
                    seen.lock().unwrap().push(params.clone());
                    let path = params["path"].as_str().unwrap();
                    Some(if path.ends_with("gone.pdf") {
                        Err(oath_protocol::error::ProtocolError::new(
                            oath_protocol::ProtocolErrorCode::InvalidRequest,
                            "gone.pdf could not be read",
                        ))
                    } else if params["password"] != "open sesame " {
                        Ok(Response::SessionGiveFile(Gave::Locked))
                    } else {
                        Ok(Response::SessionGiveFile(Gave::Held {
                            uri: "oath:artifact_a".into(),
                            name: "plan.pdf".into(),
                            described: "a PDF of 2 pages".into(),
                            bytes: 2_150_000,
                        }))
                    })
                }
                Method::SessionSay => {
                    seen.lock().unwrap().push(params.clone());
                    Some(Ok(Response::SessionSay(
                        oath_protocol::command::SessionSayResult {
                            said_to: SaidTo::Turn,
                            cursor: None,
                        },
                    )))
                }
                _ => None,
            })
            .await;
        let (mut keyboard, input) = tokio::io::duplex(1024);
        let (written, mut printed_rx) = tokio::sync::mpsc::unbounded_channel();
        let shell = Shell::new(client, crate::test_host::SESSION.parse().unwrap());
        let running = tokio::spawn(async move {
            let mut renderer = crate::render::LineRenderer::new(Written(written));
            shell.run(events, input, &mut renderer, None).await
        });
        let mut printed = String::new();
        for (typed, until) in [
            (":attach plan.pdf\nwhat does it cost?\n", "has a password"),
            ("open says me\n", "that is not its password"),
            ("open sesame \n", "plan.pdf, a PDF of 2 pages, 2.1 MB"),
            (":attach gone.pdf\nand this?\n", "type it again"),
        ] {
            keyboard.write_all(typed.as_bytes()).await.unwrap();
            while !printed.contains(until) {
                let wait = std::time::Duration::from_secs(30);
                let bytes = tokio::time::timeout(wait, printed_rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("{until:?} was not printed:\n{printed}"))
                    .expect("the shell is still running");
                printed.push_str(&String::from_utf8(bytes).unwrap());
            }
        }
        drop(keyboard);
        running.await.unwrap().unwrap();
        assert!(!printed.contains("sesame"), "{printed}");
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 5, "{calls:?}");
        assert_eq!(calls[0]["path"], "/home/pat/project/plan.pdf");
        assert_eq!(calls[3]["text"], "what does it cost?");
        assert_eq!(calls[3]["attachments"][0]["uri"], "oath:artifact_a");
        assert_eq!(calls[4]["path"], "/home/pat/project/gone.pdf");
    }
}
