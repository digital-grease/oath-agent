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

use std::sync::Arc;

use oath_core::ids::{ExtensionId, SessionId};
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionDetachParams, SessionPromptParams,
};
use oath_protocol::cursor::EventCursor;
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
}

/// The presentation client.
#[derive(Debug)]
pub struct Shell {
    client: Arc<Client>,
    session_id: SessionId,
}

impl Shell {
    /// A shell over an established connection.
    #[must_use]
    pub const fn new(client: Arc<Client>, session_id: SessionId) -> Self {
        Self { client, session_id }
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
        let mut outcome = ShellOutcome {
            cursor: resume_from,
            events_seen: 0,
            prompts_sent: 0,
            incomplete: false,
        };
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
        let mut input_open = true;
        // A prompt sent but not yet answered. Input ending does not end the
        // shell while one is outstanding: the person asked for something, and
        // the events it produces are what they asked to see.
        let mut awaiting = 0u64;

        loop {
            tokio::select! {
                // Events first: a shell that answered input before drawing what
                // already happened would show a stale session to type into.
                biased;

                frame = events.next() => match frame {
                    Some(frame) => {
                        let mine = frame.session_id.is_none_or(|id| id == self.session_id);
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
                        if let Some(cursor) = frame.cursor
                            && frame.session_id == Some(self.session_id)
                        {
                            // Kept, not compared: a client's only operations on a
                            // cursor are "keep the newest one I was given" and
                            // "give it back", and frames arrive in committed
                            // order, so the newest is the last.
                            if !outcome.incomplete {
                                outcome.cursor = Some(cursor);
                            }
                            outcome.events_seen += 1;
                            renderer.event(&frame);
                            continue;
                        }
                        if mine {
                            // A frame may carry no session, and a client must
                            // not discard one that does not.
                            renderer.event(&frame);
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
                            let session_id = self.session_id;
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
                        let (text, integration_prompt) =
                            match oath_protocol::prompt_command::parse(&line) {
                                Some(Ok((invoked, words))) => (words, Some(invoked)),
                                Some(Err(why)) => {
                                    renderer.line(&format!("(not sent: {why})"));
                                    continue;
                                }
                                None => (line, None),
                            };
                        outcome.prompts_sent += 1;
                        awaiting += 1;
                        // Sent from its own task so the session keeps rendering
                        // while the turn runs.
                        let client = Arc::clone(&self.client);
                        let session_id = self.session_id;
                        let sent = sent_tx.clone();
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
            .call(Request::SessionDetach(SessionDetachParams {
                session_id: self.session_id,
            }))
            .await;
        Ok(outcome)
    }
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
