//! Turning protocol frames into something a person can read.
//!
//! The server emits domain events and the client decides what they look like.
//! Every decision about *appearance* is in this file, and every decision about
//! *meaning* is in the protocol. A renderer that needed to know what a
//! `turn.completed` implies for the session would be reimplementing domain
//! logic in a frontend ("no app should reimplement domain logic").

use oath_core::text::{reveal, reveal_keeping_lines};
use oath_protocol::dto::{ApprovalArguments, SessionSnapshot};
use oath_protocol::envelope::EventFrame;

mod answers;
mod calls;
mod ending;
mod thinking;
mod undo;
pub use answers::{
    answer_letter, answer_named, answer_word, answerable, approval_whole_lines, change_lines,
    model_choices, model_lines, reach_lines, reach_words, reasoning_lines, reasoning_set_lines,
    speed_lines, speed_set_lines,
};
pub use calls::{
    CallBrief, CallOutcome, OUTCOME_HEAD, SUMMARY_VALUE, call_brief, call_outcome, call_summary,
};
pub use ending::{
    class_words, cost, outcome_line, percent, price_words, tokens, turn_end_brief,
    turn_end_frame_lines, turn_end_lines, usage_line,
};
pub use thinking::{THINKING_MARK, thinking_lines};
pub use undo::{
    PUBLISH_WAITED, left_out_line, listing_lines, outcome_lines, plan_lines, published_lines,
    span_closed_line, span_taken_lines, target_text,
};

/// Where the shell's output goes.
///
/// The seam between the session loop and what draws it: the line shell's
/// [`LineRenderer`], and the full-screen client's renderer
/// (`crate::client::ClientRenderer`), which hands every line, snapshot and
/// frame to its screen. It deliberately has no notion of a cursor, a region, or
/// a colour: a `Renderer` that did would make the shell's logic un-testable
/// without a terminal. One option a command offers (a command that takes an
/// option offers its options to pick from).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// What it shows.
    pub label: String,
    /// What it says beside, a step down.
    pub detail: String,
    /// The line handled as if typed when it is chosen: `:pin box`.
    pub line: String,
    /// Whether it is what is in effect now.
    pub current: bool,
}

/// What a command offers to pick from, under a title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choices {
    /// What they are: `models`.
    pub title: String,
    /// Each, in the order offered.
    pub items: Vec<Choice>,
}

pub trait Renderer: Send {
    /// Show one line.
    fn line(&mut self, text: &str);

    /// Say why the session loop ended where it was the host's doing and not
    /// the person's: the host closed the connection. A line in the line
    /// shell; the full-screen client also prints it as it leaves, whether
    /// or not it prints its transcript.
    fn ended(&mut self, why: &str) {
        self.line(why);
    }

    /// Show `lines` apart from the session's history, under `title`: what
    /// `:status`, `:usage`, `:context` and `:show approval` asked for. The
    /// full-screen client opens an overlay; the line shell prints the lines.
    fn overlay(&mut self, title: &str, lines: &[String]) {
        let _ = title;
        for line in lines {
            self.line(line);
        }
    }

    /// Show `more` of what a program prints. The full-screen client opens a
    /// view of it, adds to it, and holds what `more` gives it for as long as it
    /// is open; the line shell prints what there is and holds nothing, so no
    /// more comes.
    fn followed(&mut self, more: crate::kept::Followed) {
        self.line(&format!("({})", more.title));
        for line in more.lines.iter().chain(&more.unfinished) {
            self.line(&format!("  {line}"));
        }
    }

    /// Show the session's last exchange as it is opened again: `frames`, its
    /// latest prompt and the answers its root agent gave after it. The line
    /// shell prints them bounded (`crate::shell::recap_lines`); the full-screen
    /// client draws them as it draws any prompt and answer.
    fn recap(&mut self, frames: &[EventFrame], root_agent: Option<oath_core::ids::AgentId>) {
        for line in crate::shell::recap_lines(frames, root_agent) {
            self.line(&line);
        }
    }

    /// Ask the person for what the next line they type answers, `hidden` where what they
    /// type is not to be seen: a file's password. The line shell prints it and hides what
    /// the terminal shows; the full-screen client turns its input box to it.
    fn asks(&mut self, label: &str, hidden: bool) {
        let _ = hidden;
        self.line(&format!("({label})"));
    }

    /// What was asked was answered.
    fn asked_no_more(&mut self) {}

    /// Whether a line that is a file's path and nothing else is asked about before it is sent:
    /// only the line shell at a terminal does, the full-screen client having offered to attach
    /// one as it was pasted.
    fn asks_of_paths(&self) -> bool {
        false
    }

    /// The files that go with the person's next message, by name, as they change: the
    /// full-screen client's input box names them.
    fn with_next(&mut self, files: &[String]) {
        let _ = files;
    }

    /// Give back a message that was not sent because a file it was to go with was not
    /// attached: the full-screen client puts it in its input box again.
    fn unsent(&mut self, message: &str) {
        self.line(&format!(
            "(not sent, since a file was not attached; type it again to send it without: {})",
            oath_core::text::reveal(message)
        ));
    }

    /// Offer `choices` to pick from: the full-screen client opens a picker,
    /// whose choice it handles as the choice's line typed; the line shell
    /// prints `lines`, which say the same.
    fn choose(&mut self, choices: &Choices, lines: &[String]) {
        let _ = choices;
        for line in lines {
            self.line(line);
        }
    }

    /// The model the session's route holds and the reasoning level its turns
    /// prefer, read again as they may have changed: the full-screen client's
    /// header shows them; the line shell says nothing of it.
    fn heading(&mut self, model: Option<&str>, reasoning: Option<&str>) {
        let _ = (model, reasoning);
    }

    /// Show what a session looks like on attach.
    ///
    /// A snapshot is a projection, not history: what it can say is what the
    /// session *is* right now.
    fn snapshot(&mut self, snapshot: &SessionSnapshot, replayed: bool) {
        self.line(&format!("session   {}", snapshot.session.session_id));
        self.line(&format!("status    {:?}", snapshot.session.status));
        match &snapshot.root_task {
            Some(task) => {
                self.line(&format!("task      {} {:?}", task.task_id, task.status));
                self.line(&format!("objective {}", task.objective));
                // Its taint, never cleared within it: why each send outward is
                // asked about.
                for taint in &task.taints {
                    self.line(&format!(
                        "tainted   {}; each send outward is asked about",
                        describe_taint(taint)
                    ));
                }
            }
            None => self.line("task      none"),
        }
        // Its questions waiting for an answer, which `oath approval resolve`
        // gives; one asked for a taint names it and its source, and is answered
        // once, for its task, or no. Each says what its call sends, beneath it,
        // behind the gutter.
        for pending in &snapshot.pending_approvals {
            self.line(&format!(
                "approval  {} asks to allow {} on {}: {}{}",
                pending.approval_id,
                reveal(&pending.capability),
                reveal(&pending.resource),
                reveal(&pending.reason),
                pending
                    .taint
                    .as_ref()
                    .map(|taint| format!(
                        " [tainted: {}; answer once, task or deny]",
                        describe_taint(taint)
                    ))
                    .unwrap_or_default(),
            ));
            // Each answer with what it reaches.
            for line in reach_lines(&pending.capability, &pending.reach) {
                self.line(&line);
            }
            if let Some(arguments) = &pending.arguments {
                for line in sends(arguments, &pending.approval_id.to_string()) {
                    self.line(&line);
                }
            }
        }
        // A task its daemon did not continue by itself, waiting for the
        // person, who is told why.
        if let Some(held) = &snapshot.session.held {
            self.line(&format!("held      {}", held_line(held)));
        }
        if snapshot.usage.invocations > 0 {
            self.line(&format!(
                "usage     {} in / {} out over {} invocation(s)",
                snapshot.usage.sent_tokens(),
                snapshot.usage.output_tokens,
                snapshot.usage.invocations
            ));
        }
        // What the host could not confirm, for the person to settle: never
        // shown as a failure.
        for unknown in &snapshot.unknown_operations {
            let call = unknown.tool.as_deref().unwrap_or(&unknown.kind);
            self.line(&format!(
                "unknown   {} {}{}: may have taken effect; settle it with \
                 `oath operation resolve {} --happened` or `--did-not-happen`",
                unknown.operation_id,
                call,
                unknown
                    .target
                    .as_deref()
                    .map(|target| format!(" ({})", reveal(target)))
                    .unwrap_or_default(),
                unknown.operation_id,
            ));
        }
        // Its root's questions waiting for the person, whose next line
        // answers the oldest, and its processes still running, by identity
        // alone.
        for question in &snapshot.pending_questions {
            self.line(&format!(
                "question  {} {} (your next line answers it, `:decline` says you would rather not)",
                question.question_id,
                reveal(&question.question)
            ));
        }
        // Its calls waiting for their person to sign in to a remote MCP
        // server: the person starts the sign-in, or declines it, from here. One
        // from an execution's code says so.
        for pending in &snapshot.pending_sign_ins {
            self.line(&format!(
                "sign-in   {}{} waits for you to sign in to integration {}{}: `:signin {}` \
                 starts it, `:decline {}` declines it",
                pending.tool,
                if pending.from_code {
                    ", called from Python,"
                } else {
                    ""
                },
                pending.integration,
                pending
                    .issuer
                    .as_deref()
                    .map(|issuer| format!(" at {issuer}"))
                    .unwrap_or_default(),
                pending.integration_id,
                pending.integration_id,
            ));
        }
        // Its folder's instruction files an agent may have changed, each
        // compiled as evidence and not followed until the person accepts it.
        // One holding characters no person can see names them, before it is
        // accepted.
        for unaccepted in &snapshot.unaccepted_instructions {
            // Accepted only once shown: `:show` prints its content and its
            // difference from the version last accepted, and `:accept`
            // accepts what it printed.
            self.line(&format!(
                "changed   {} changed while an agent could have written it, and is not \
                 followed (it is at {}): `:show {}` prints it and its difference from the \
                 version you accepted before, then `:accept {}` accepts what was shown{}",
                reveal(&unaccepted.path),
                unaccepted.digest,
                reveal(&unaccepted.path),
                reveal(&unaccepted.path),
                if unaccepted.invisible.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; it holds characters you cannot see: {}",
                        unaccepted.invisible.join(", ")
                    )
                }
            ));
        }
        // Its folder's instruction files while the person has not trusted
        // it: there, not followed, and how to trust it, which only the
        // model was told before.
        if !snapshot.untrusted_instructions.is_empty() {
            self.line(&untrusted_line(
                &snapshot.untrusted_instructions,
                snapshot.session.workspace.as_deref(),
            ));
        }
        // The tools its agents selected that their server changed since the
        // person accepted them, offered to no model until the person
        // accepts each: the integration and the commands that show and
        // accept it.
        for server in &snapshot.editor_servers {
            if let (false, Some(extension)) = (server.takes_part, server.extension_id) {
                self.line(&format!(
                    "waits     server `{}` of your editor's; `oath extension enable {extension}` lets it \
                     run, with `--read`, `--write`, `--web` or `--own-network` for more",
                    reveal(&server.name),
                ));
            }
        }
        for held in &snapshot.held_back_tools {
            self.line(&format!(
                "held back {} of integration {}: its server changed it since you accepted it, \
                 and it is not offered; `oath extension tools {}` shows it, `oath extension tools \
                 accept {} {} --digest {}` accepts it",
                reveal(&held.local_name),
                reveal(&held.integration),
                reveal(&held.integration),
                reveal(&held.integration),
                reveal(&held.tool),
                held.digest,
            ));
        }
        // The tasks its agent gave agent programs, each under its own name.
        for task in &snapshot.program_tasks {
            for line in oath_protocol::program_words::lines(task, TYPED) {
                self.line(&line);
            }
        }
        for process in &snapshot.processes {
            self.line(&format!(
                "process   {} started by {} at {}",
                process.process_id, process.agent_id, process.started_at
            ));
        }
        // A session a restore archived names the session its conversation
        // continues.
        if let Some(continues) = snapshot.continued_in {
            self.line(&format!(
                "continued a restore archived this session: its conversation continues in \
                 session {continues} (`oath session attach {continues}`)"
            ));
        }
        self.line(&format!(
            "cursor    {}{}",
            snapshot.cursor,
            if replayed {
                " (history replayed)"
            } else {
                " (starting from this snapshot)"
            }
        ));
    }

    /// Show one event frame: in words, or not at all, a frame no words
    /// describe shown only behind `:verbose`, raw.
    fn event(&mut self, frame: &EventFrame) {
        // A line-based shell shows an answer whole, when its message
        // completes; each part streamed as it arrived would be a line of its
        // own.
        if matches!(
            frame.event,
            oath_protocol::event_name::PublicEvent::AgentOutputDelta
                | oath_protocol::event_name::PublicEvent::AgentThinkingDelta
                | oath_protocol::event_name::PublicEvent::OperationOutput
        ) {
            return;
        }
        if let Some(text) = words(frame) {
            self.line(&text);
        }
    }

    /// Show what a model says beside its answer from now on, where it is not,
    /// and not where it is: `:thinking`. Says which it is now.
    fn turn_thinking(&mut self) -> bool {
        false
    }

    /// Say that the session wants its person: a question arrived, or a turn of
    /// the root agent's ended, live. The line shell rings the terminal's bell
    /// where `[notify] bell` asks it to; the full-screen client rings it and
    /// marks its title. Nothing by default.
    fn wants_person(&mut self, why: Wanted) {
        let _ = why;
    }
}

/// Why a session wants its person, which the bell and the title tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    /// A question arrived: an approval, the agent's question or a sign-in.
    Question,
    /// A turn of the session's root agent ended.
    TurnEnded,
}

/// Why `frame` wants its person, live, `root` the session's root agent:
/// a question raised, or the root's turn ended; `None` for any other
/// frame, a child's turn's end among them.
#[must_use]
pub fn wanted(frame: &EventFrame, root: Option<oath_core::ids::AgentId>) -> Option<Wanted> {
    match frame.event.as_str() {
        "approval.requested" | "session.question.asked" | "integration.sign_in.requested" => {
            Some(Wanted::Question)
        }
        "turn.completed"
            if root.is_none_or(|root| frame.agent_id.is_none_or(|agent| agent == root)) =>
        {
            Some(Wanted::TurnEnded)
        }
        _ => None,
    }
}

/// The tool that changes a workspace's file, whose call names the file and
/// the lines it changes (`crates/runtime`'s `patch`).
pub const PATCH_TOOL: &str = "patch";

/// The file a `patch` call's frame changes, as its arguments name it in
/// the session's folder, and its first changed line: the least
/// `first_line` or `before_line` its operations name, 1 for a file made
/// whole; a renamed file at its new name. `None` for any other frame, a
/// call whose arguments are kept as an artifact rather than carried, one
/// that deletes its file, and one that cannot be read.
#[must_use]
pub fn changed_file(frame: &EventFrame) -> Option<(String, u32)> {
    if frame.event.as_str() != "tool.call.requested"
        || frame.data.get("tool_name").and_then(|v| v.as_str()) != Some(PATCH_TOOL)
    {
        return None;
    }
    let arguments = frame
        .data
        .get("arguments")
        .and_then(|a| a.get("text"))
        .and_then(|t| t.as_str())?;
    let arguments: serde_json::Value = serde_json::from_str(arguments).ok()?;
    let mut path = arguments.get("path")?.as_str()?.to_owned();
    let operations = arguments.get("operations")?.as_array()?;
    let mut line: Option<u64> = None;
    for operation in operations {
        match operation.get("op").and_then(|op| op.as_str()) {
            Some("DELETE_FILE") => return None,
            Some("RENAME") => path = operation.get("to")?.as_str()?.to_owned(),
            _ => {}
        }
        for named in ["first_line", "before_line"] {
            if let Some(at) = operation.get(named).and_then(serde_json::Value::as_u64) {
                line = Some(line.map_or(at, |least| least.min(at)));
            }
        }
    }
    if path.is_empty() {
        return None;
    }
    let line = u32::try_from(line.unwrap_or(1)).unwrap_or(u32::MAX).max(1);
    Some((path, line))
}

/// How one frame reads.
///
/// Kept a free function so it can be tested without a renderer, and written as a
/// lookup on the wire name rather than on a domain type: a frontend sees names,
/// the wire vocabulary is not the domain one. An unrecognised name still prints,
/// because a client that silently swallowed events it had not been taught would
/// hide exactly the events a new milestone adds.
#[must_use]
pub fn describe(frame: &EventFrame) -> String {
    words(frame).unwrap_or_else(|| format!("  {}", frame.event))
}

/// What a person speaks to an agent program with, in either shell.
pub(crate) const TYPED: oath_protocol::program_words::Typed =
    oath_protocol::program_words::Typed::SHELL;

/// How one frame reads in words, or `None` for one no words describe: a
/// person's transcript shows no raw dotted event name, which `:verbose`
/// shows. A call that failed is said as failed, with its class, so a retried
/// call reads as a failure and the call after it, never as several completions;
/// a call that answered is said by its answer.
#[must_use]
pub fn words(frame: &EventFrame) -> Option<String> {
    if frame.event.as_str().starts_with("program_task.") {
        return oath_protocol::program_words::words(frame, TYPED);
    }
    // A command a program had run, and what came of it, is under its name.
    let whose = oath_protocol::program_words::whose(frame);
    match frame.event.as_str() {
        // What the host says of a model call: a wait, a refusal another model
        // answers for, what a deployment does less of.
        "inference.waiting" | "inference.refused" | "inference.noted" => {
            oath_protocol::inference_words::words(frame)
                .map(|said| format!("  {}", said.replace('\n', "\n  ")))
        }
        // Something a running process is kept from changed under it.
        "sandbox.cover.changed" => {
            oath_protocol::cover_words::words(frame).map(|said| format!("  ({said})"))
        }
        // A change of their settings, waiting for them or answered by them.
        "setting.proposed" | "setting.applied" | "setting.undone" | "setting.dismissed" => {
            oath_protocol::proposal_words::words(frame, oath_protocol::proposal_words::Way::Shell)
                .map(|said| format!("  ({said})"))
        }
        "turn.message.heard" => Some("  (your agent has read what you said)".to_owned()),
        "turn.message.withdrawn" => {
            Some("  (you took back what you said: your agent does not answer it)".to_owned())
        }
        "session.user_message.received" | "turn.message.received" => {
            let said = text_of(frame, "content").map(|text| {
                match oath_protocol::inference_words::given(frame) {
                    Some(given) => format!("> {text}\n  ({given})"),
                    None => format!("> {text}"),
                }
            });
            // The MCP prompt the person invoked with it: its name and where its
            // server's answer is kept, never the answer, which is the server's
            // words.
            match frame.data.get("integration_prompt") {
                Some(invoked) => {
                    let field = |name: &str| invoked.get(name).and_then(|v| v.as_str());
                    let note = format!(
                        "  invoked the MCP prompt {} of integration {}; its server's answer is \
                         artifact {}",
                        field("prompt").unwrap_or("?"),
                        field("integration_id").unwrap_or("?"),
                        invoked
                            .get("answer")
                            .and_then(|a| a.get("artifact_id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("?")
                    );
                    Some(match said {
                        Some(said) if said != "> " => format!("{said}\n{note}"),
                        _ => format!(">{note}"),
                    })
                }
                None => said,
            }
            .map(|said| match said_to_the_turn(frame) {
                Some(when) => format!("{said}\n  ({when})"),
                None => said,
            })
        }
        // An answer cut off is marked, its text kept as said.
        "session.assistant_message.completed" => text_of(frame, "content").map(|text| {
            let mut said = match oath_protocol::inference_words::cut_off(frame) {
                Some(cut) => format!("< {text}\n  ({cut})"),
                None => format!("< {text}"),
            };
            // What it took from files, and where, under it.
            if let Some(sources) = oath_protocol::inference_words::sources(frame, |_| None) {
                said.push_str(&format!("\n\n{}", reveal_keeping_lines(&sources)));
            }
            said
        }),
        // What the agent wrote for the person as it worked, marked as no answer.
        "session.assistant_progress.recorded" => {
            text_of(frame, "content").map(|text| thinking_lines(&text).join("\n"))
        }
        // What the call does, in a few words: a file a patch changes named with
        // its first changed line, so the full-screen client opens it there.
        "tool.call.requested" => calls::call_summary(frame).map(|said| format!("  {said}")),
        "operation.completed" => Some(format!(
            "  {whose}ok{}",
            text_of(frame, "observation").map_or_else(String::new, |seen| format!(": {seen}"))
        )),
        // The status, not the event name. Keep an ambiguous outcome from
        // collapsing into "failed": showing `UNKNOWN` as a failure would tell a
        // person the effect definitely did not happen, which is the one thing
        // nobody knows.
        "operation.failed" => {
            let status = frame
                .data
                .get("status")
                .and_then(|value| value.as_str())
                .unwrap_or("FAILED");
            let detail = frame
                .data
                .get("error")
                .and_then(|value| value.as_str())
                .map_or_else(String::new, |why| format!(": {why}"));
            Some(match status {
                "UNKNOWN" => format!("  {whose}outcome unknown{detail}"),
                "CANCELLED" => format!("  {whose}cancelled{detail}"),
                _ => format!("  {whose}failed{detail}"),
            })
        }
        // The design endings name themselves: the name is the status, and the
        // reason is the host's words.
        "operation.cancelled" | "operation.unknown" => {
            let detail = frame
                .data
                .get("reason")
                .and_then(|value| value.as_str())
                .map_or_else(String::new, |why| format!(": {why}"));
            Some(if frame.event.as_str() == "operation.unknown" {
                format!("  outcome unknown{detail}")
            } else {
                format!("  cancelled{detail}")
            })
        }
        "operation.resolved" => frame
            .data
            .get("resolution")
            .and_then(|value| value.as_str())
            .map(|resolution| match resolution {
                "HAPPENED" => "  settled by a person: it happened".to_owned(),
                _ => "  settled by a person: it did not happen".to_owned(),
            }),
        // A question, and how it ended. The shell shows it and does not answer
        // it: `oath approval resolve` does. One asked for a task's taint so,
        // its reason naming the source, and is answered once, for the task, or
        // no. What its call sends follows it, behind the gutter, bounded with a
        // way to read the whole.
        "approval.requested" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("capability").map(|capability| {
                let approval = field("approval_id").unwrap_or("?");
                let mut shown = format!(
                    "  asks to allow {} on {}: {}; answer with oath approval resolve {}{}",
                    reveal(capability),
                    reveal(field("resource").unwrap_or("its resource")),
                    reveal(field("reason").unwrap_or("no reason given")),
                    reveal(approval),
                    if field("taint").is_some() {
                        " once, task or deny: its task read private data"
                    } else {
                        ""
                    },
                );
                // Each answer with what it reaches, before it is chosen,
                // and how to give it here.
                let reach: Vec<oath_protocol::dto::ApprovalReach> = frame
                    .data
                    .get("reach")
                    .and_then(|value| serde_json::from_value(value.clone()).ok())
                    .unwrap_or_default();
                for line in reach_lines(capability, &reach) {
                    shown.push('\n');
                    shown.push_str(&line);
                }
                shown.push_str(
                    "\n    `:a <letter>` answers it here; a policy answer is sent with `:a p yes`",
                );
                if let Some(arguments) = frame.data.get("arguments").and_then(|value| {
                    serde_json::from_value::<ApprovalArguments>(value.clone()).ok()
                }) {
                    for line in sends(&arguments, &reveal(approval)) {
                        shown.push('\n');
                        shown.push_str(&line);
                    }
                }
                shown
            })
        }
        // A task read private data: from then on each of its sends outward is
        // asked about.
        "task.tainted" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("task_id").map(|task| {
                format!(
                    "  task {task} read private data from integration {}{}; each of its sends \
                     outward is asked about",
                    field("integration_id").unwrap_or("?"),
                    field("from_task_id")
                        .map(|from| format!(", passed from task {from}"))
                        .unwrap_or_default(),
                )
            })
        }
        // The root agent's question to the person: the shell needs nothing new
        // to answer it, since the person's next line is the answer.
        "session.question.asked" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("question").map(|question| {
                let question = reveal(question);
                let choices: Vec<String> = frame
                    .data
                    .get("choices")
                    .and_then(serde_json::Value::as_array)
                    .map(|choices| {
                        choices
                            .iter()
                            .filter_map(|c| c.as_str())
                            .map(|c| reveal(c).into_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                if choices.is_empty() {
                    format!("? {question} (your next line answers it, `:decline` says you would rather not)")
                } else {
                    format!(
                        "? {question} [{}] (your next line answers it, `:decline` says you would rather not)",
                        choices.join(" / ")
                    )
                }
            })
        }
        "session.question.answered" => Some(match oath_protocol::inference_words::given(frame) {
            _ if frame.data["declined"] == true => {
                "  you would rather not say, and your agent is told".to_owned()
            }
            Some(given) => format!("  answered, {given}"),
            None => "  answered".to_owned(),
        }),
        "session.question.withdrawn" => Some("  the question was withdrawn".to_owned()),
        "approval.granted" => frame
            .data
            .get("resolution")
            .and_then(|value| value.as_str())
            .map(|resolution| format!("  allowed, {resolution}")),
        "approval.denied" => Some("  refused".to_owned()),
        "approval.expired" => Some("  the question expired unanswered".to_owned()),
        "approval.cancelled" => Some("  the question was withdrawn".to_owned()),
        // The replay an attach asked for is all shown.
        "session.caught_up" => Some("  (caught up; what follows is live)".to_owned()),
        // The daemon's configuration or its executable changed since it
        // started; a restart applies it.
        "daemon.configuration_changed" => Some(configuration_changed(frame)),
        // Mining's drafts wait for the person.
        "eval.drafts_waiting" => frame
            .data
            .get("waiting")
            .and_then(serde_json::Value::as_u64)
            .map(|n| format!("  {n} mined case draft(s) wait for you: oath eval drafts")),
        // What an execution displayed: a line naming each representation and
        // its artifact, and the display's text form. The shell prints text and
        // nothing else, so HTML and SVG, which can carry script, are named,
        // never rendered.
        "kernel.display.produced" => Some(display(frame)),
        // A call held for its person's sign-in: one from an execution's code,
        // whose turn goes on running, is shown with the commands that start and
        // decline it, saying it comes from Python; the model's is, once its
        // turn waits, by `turn.waiting` below.
        "integration.sign_in.requested" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("integration_id").map(|integration| {
                let tool = field("tool").unwrap_or("a call");
                if frame
                    .data
                    .get("from_code")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    format!(
                        "  {tool}, called from Python, waits for you to sign in to integration \
                         {integration}, nothing of it sent: `:signin` starts it, `:decline` \
                         declines it"
                    )
                } else {
                    format!(
                        "  {tool} is held, nothing of it sent, until you sign in to integration \
                         {integration}"
                    )
                }
            })
        }
        // The person declined: the held calls it names are not sent.
        "integration.sign_in.declined" => frame
            .data
            .get("operation_ids")
            .and_then(serde_json::Value::as_array)
            .map(|operations| {
                format!(
                    "  declined: {} held call(s) will not be sent",
                    operations.len()
                )
            }),
        // A call held for its person's sign-in: the shell starts it or declines
        // it.
        "turn.waiting" => frame
            .data
            .get("integration_id")
            .and_then(|value| value.as_str())
            .map(|integration| {
                format!(
                    "  waits for you to sign in to integration {integration}: `:signin` starts \
                     it, `:decline` declines it"
                )
            }),
        // A person's restore, as it begins, completes or is rolled back:
        // identities and counts, and a rollback's path and reason revealed.
        "workspace.restore.started" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("restore_id").map(|restore| {
                format!(
                    "  restore {restore} began{}",
                    field("fork_session_id")
                        .map(|fork| format!(", to continue in session {fork}"))
                        .unwrap_or_default()
                )
            })
        }
        "workspace.restored" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("restore_id").map(|restore| {
                format!(
                    "  restore {restore} completed{}",
                    field("continued_in")
                        .map(|session| format!(": the conversation continues in session {session}"))
                        .unwrap_or_default()
                )
            })
        }
        "workspace.restore.rolled_back" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("restore_id").map(|restore| {
                format!(
                    "  restore {restore} was rolled back{}{}",
                    field("path")
                        .map(|path| format!(" at {}", reveal(path)))
                        .unwrap_or_default(),
                    field("reason")
                        .map(|why| format!(": {}", reveal(why)))
                        .unwrap_or_default()
                )
            })
        }
        // Why it ended and what it used, two lines.
        "turn.completed" => turn_end_frame_lines(frame).map(|lines| lines.join("\n")),
        "inference.invocation.completed" => invocation_words(frame),
        // A task its daemon did not continue by itself.
        "task.continuation.held" => {
            serde_json::from_value::<oath_protocol::dto::HeldTask>(frame.data.clone())
                .ok()
                .map(|held| format!("  {}", held_line(&held)))
        }
        _ => None,
    }
}

/// A model call's end in words: one that failed, with its class; one
/// cancelled; nothing for one that answered, whose answer says it.
fn invocation_words(frame: &EventFrame) -> Option<String> {
    match frame.data.get("finish_reason").and_then(|v| v.as_str())? {
        "ERROR" => Some(
            match frame
                .data
                .get("error_class")
                .and_then(|class| serde_json::from_value(class.clone()).ok())
            {
                Some(class) => format!("  a model call failed: {}", class_words(class)),
                None => "  a model call failed".to_owned(),
            },
        ),
        "CANCELLED" => Some("  a model call was cancelled".to_owned()),
        _ => None,
    }
}

/// How a display reads: its index, each representation's media type, size
/// and artifact, and its text form, its control characters but newlines
/// and tabs made visible, so a display's text, which the model's code
/// wrote, cannot move the cursor or recolour the terminal.
/// `daemon.configuration_changed`'s line: each file changed since the
/// daemon read it, or taken up since, whether its executable was replaced, and what applies
/// it, every word the host's revealed.
fn configuration_changed(frame: &EventFrame) -> String {
    let files: Vec<String> = frame
        .data
        .get("files")
        .and_then(serde_json::Value::as_array)
        .map(|files| {
            files
                .iter()
                .filter_map(|f| f.get("path").and_then(serde_json::Value::as_str))
                .map(|path| reveal(path).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let replaced = frame
        .data
        .get("executable_replaced")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let restart = frame
        .data
        .get("restart")
        .and_then(serde_json::Value::as_str)
        .map_or_else(String::new, |r| format!("; {}", reveal(r)));
    let mut said = Vec::new();
    let taken = frame.data.get("taken").and_then(serde_json::Value::as_bool) == Some(true);
    if !files.is_empty() {
        said.push(format!(
            "{}: {}",
            if taken {
                "settings taken up"
            } else {
                "changed since the daemon read it"
            },
            files.join(", ")
        ));
    }
    if replaced {
        said.push("the oath on disk is not the one running".to_owned());
    }
    format!("  {}{restart}", said.join("; "))
}

fn display(frame: &EventFrame) -> String {
    let field = |value: &serde_json::Value, name: &str| {
        value
            .get(name)
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .unwrap_or_else(|| "?".to_owned())
    };
    let representations: Vec<String> = frame
        .data
        .get("representations")
        .and_then(serde_json::Value::as_array)
        .map(|all| {
            all.iter()
                .map(|r| {
                    format!(
                        "{} {} bytes in {}",
                        field(r, "media_type"),
                        field(r, "size"),
                        field(r, "artifact_id")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut line = format!(
        "  display {}: {}",
        field(&frame.data, "index"),
        if representations.is_empty() {
            "nothing kept".to_owned()
        } else {
            representations.join(", ")
        }
    );
    if let Some(text) = frame.data.get("text").and_then(|t| t.as_str()) {
        line.push('\n');
        line.push_str(&reveal_keeping_lines(text));
    }
    line
}

/// The most lines of what a call sends a question shows.
///
/// **Provisional**: a screen's worth, enough to read an issue's body or a
/// command; more is a document, not a question, and `oath approval show` prints
/// it whole.
pub const SENDS_LINES: usize = 40;

/// The most characters of what a call sends a question shows, counted as
/// shown, escapes included.
///
/// **Provisional**, for [`SENDS_LINES`]'s reason.
pub const SENDS_CHARS: usize = 4_000;

/// What leads every line of a call's arguments, so that no line of the
/// call's can read as the host's own.
pub const GUTTER: &str = "  │ ";

/// What a question's call sends, as the shell and `oath session show`
/// print it beneath the question: `sends:`, then the arguments, pretty-printed
/// when they are JSON, each line behind [`GUTTER`] with every character no
/// person can see written as its escape, at most [`SENDS_LINES`] lines or
/// [`SENDS_CHARS`] characters, and past either a line in the host's words
/// saying how much more there is and the command that prints it whole. Never
/// silently cut. Arguments too large to be recorded inline are shown by their
/// preview, with that line always, since the preview is not the whole.
#[must_use]
pub fn sends(arguments: &ApprovalArguments, approval_id: &str) -> Vec<String> {
    let (text, stored) = match arguments {
        ApprovalArguments::Inline { text } => (text.as_str(), None),
        ApprovalArguments::Stored {
            artifact_id,
            preview,
        } => (preview.as_str(), Some(artifact_id)),
    };
    let lines = sent_lines(text, stored.is_none());
    let mut out = vec![match stored {
        None => "  sends:".to_owned(),
        Some(artifact) => format!("  sends (stored as artifact {artifact}; its preview):"),
    }];
    let mut chars = 0;
    let mut shown_lines = 0;
    let mut cut_chars = 0;
    for line in &lines {
        let length = line.chars().count();
        if shown_lines == SENDS_LINES || chars == SENDS_CHARS {
            break;
        }
        if chars + length > SENDS_CHARS {
            let room = SENDS_CHARS - chars;
            out.push(format!(
                "{GUTTER}{}",
                line.chars().take(room).collect::<String>()
            ));
            cut_chars = length - room;
            shown_lines += 1;
            break;
        }
        out.push(format!("{GUTTER}{line}"));
        chars += length;
        shown_lines += 1;
    }
    let more_lines = lines.len() - shown_lines;
    let more_chars = cut_chars
        + lines
            .iter()
            .skip(shown_lines)
            .map(|line| line.chars().count())
            .sum::<usize>();
    if more_lines > 0 || more_chars > 0 {
        out.push(format!(
            "  … {more_lines} more line(s) and {more_chars} more character(s) not shown: \
             `oath approval show {approval_id}` prints it whole"
        ));
    } else if stored.is_some() {
        out.push(format!(
            "  … the preview of what is stored: `oath approval show {approval_id}` prints it whole"
        ));
    }
    out
}

/// A held-back instruction file as a person reads it before accepting it,
/// in the shell's `:show` and `oath instructions show` alike: its content as
/// the host read it behind [`GUTTER`], revealed, every character no person can
/// see named by its code point, and, for a file not accepted, its difference
/// from the version last accepted, or that none was kept. Empty when the host
/// kept no content to show: then there is nothing a person could accept from
/// what they were shown.
#[must_use]
pub fn instruction_review(shown: &oath_protocol::command::InstructionsShowResult) -> Vec<String> {
    let Some(content) = &shown.content else {
        return Vec::new();
    };
    let mut out = vec!["as the host read it:".to_owned()];
    out.extend(
        reveal_keeping_lines(content)
            .lines()
            .map(|line| format!("{GUTTER}{line}")),
    );
    if !shown.invisible.is_empty() {
        out.push(format!(
            "it holds characters you cannot see: {}; above, each is written as its escape, and \
             none reaches a model",
            oath_core::text::named_code_points(&shown.invisible)
        ));
    }
    if shown.accepted {
        return out;
    }
    match &shown.accepted_content {
        Some(before) => {
            out.push(
                "its difference from the version last accepted (- removed, + added):".to_owned(),
            );
            out.extend(
                oath_core::text::difference_lines(before, content)
                    .into_iter()
                    .map(|line| format!("{GUTTER}{line}")),
            );
        }
        None => out.push("no version of it accepted before was kept to compare with".to_owned()),
    }
    out
}

/// Everything a call sends, as `oath approval show` prints it: [`sends`]'s
/// lines, escaped behind the gutter, with no bound.
#[must_use]
pub fn sends_whole(text: &str) -> Vec<String> {
    sent_lines(text, true)
        .into_iter()
        .map(|line| format!("{GUTTER}{line}"))
        .collect()
}

/// `text` as lines to print: pretty-printed when it is JSON and `whole`,
/// every character no person can see on each line written as its escape.
fn sent_lines(text: &str, whole: bool) -> Vec<String> {
    let pretty = if whole && serde_json::from_str::<serde_json::Value>(text).is_ok() {
        pretty_json(text)
    } else {
        text.to_owned()
    };
    pretty
        .split('\n')
        .map(|line| reveal(line).into_owned())
        .collect()
}

/// `json`, known to be JSON, laid out one member to a line: every token as
/// it was recorded, in its order, so that a key given twice is shown twice
/// rather than as whichever a parser kept.
fn pretty_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len() * 2);
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut chars = json.chars().peekable();
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                out.push(c);
                // An empty object or array stays on its line.
                while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
                    chars.next();
                }
                if matches!(chars.peek(), Some('}' | ']')) {
                    out.push(chars.next().unwrap_or(' '));
                } else {
                    depth += 1;
                    newline(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_ascii_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

/// A content reference's inline text, when it has one.
///
/// A message may be inline or an artifact id, and a client that assumed the
/// first would show nothing for the second.
///
/// Shown with every character no person can see written as its escape but
/// its line breaks and tabs, so a model's or a tool's text cannot drive the
/// terminal or hide from the person.
pub(crate) fn text_of(frame: &EventFrame, field: &str) -> Option<String> {
    let content = frame.data.get(field)?;
    content
        .get("text")
        .and_then(|value| value.as_str())
        .map(|text| reveal_keeping_lines(text).into_owned())
        .or_else(|| {
            content
                .get("artifact_id")
                .and_then(|value| value.as_str())
                .map(|id| format!("[artifact {id}]"))
        })
}

/// When its agent reads what `frame`'s person said to a turn at work: nothing
/// for any other frame.
#[must_use]
pub(crate) fn said_to_the_turn(frame: &EventFrame) -> Option<&'static str> {
    if frame.event != oath_protocol::event_name::PublicEvent::TurnMessageReceived {
        return None;
    }
    let now = frame.data.get("now").and_then(serde_json::Value::as_bool) == Some(true);
    Some(if now {
        "your agent stops to read this"
    } else {
        "your agent reads this when what it is doing is done"
    })
}

/// Whether `frame` is what a model says beside its answer: what it writes for
/// its person as it works, or its reasoning.
#[must_use]
pub fn said_beside(frame: &EventFrame) -> bool {
    matches!(
        frame.event,
        oath_protocol::event_name::PublicEvent::AgentThinkingDelta
            | oath_protocol::event_name::PublicEvent::AssistantProgressRecorded
    )
}

/// A renderer that writes lines to a sink.
#[derive(Debug)]
pub struct LineRenderer<W> {
    out: W,
    bell: bool,
    /// Whether what a model says beside its answer is shown, and its reasoning
    /// as it arrives.
    thinking: bool,
    arriving: thinking::Arriving,
    /// What is typed is not shown, while a password is asked for.
    unseen: Option<crate::giving::Unseen>,
}

impl<W: std::io::Write + Send> LineRenderer<W> {
    /// Write to `out`.
    pub const fn new(out: W) -> Self {
        Self {
            out,
            bell: false,
            thinking: true,
            arriving: thinking::Arriving::new(),
            unseen: None,
        }
    }

    /// Whether what a model says beside its answer is shown to begin with:
    /// `[shell] thinking`.
    #[must_use]
    pub const fn with_thinking(mut self, thinking: bool) -> Self {
        self.thinking = thinking;
        self
    }

    /// Ring the terminal's bell when the session wants its person:
    /// `[notify] bell`, which the command line gives only where the output
    /// is a terminal.
    #[must_use]
    pub const fn with_bell(mut self, bell: bool) -> Self {
        self.bell = bell;
        self
    }
}

impl<W: std::io::Write + Send> Renderer for LineRenderer<W> {
    fn asks(&mut self, label: &str, hidden: bool) {
        self.line(&format!("({label})"));
        if hidden {
            self.unseen = Some(crate::giving::Unseen::begin());
        }
    }

    fn asks_of_paths(&self) -> bool {
        rustix::termios::isatty(std::io::stdin())
    }

    fn asked_no_more(&mut self) {
        // The line break they typed was not shown either.
        if self.unseen.take().is_some() {
            self.line("");
        }
    }

    fn line(&mut self, text: &str) {
        // A frontend that cannot write to its own terminal has nothing useful to
        // do about it, and must not take the session down over it.
        let _ = writeln!(self.out, "{text}");
        let _ = self.out.flush();
    }

    fn turn_thinking(&mut self) -> bool {
        self.thinking = !self.thinking;
        self.thinking
    }

    fn event(&mut self, frame: &EventFrame) {
        let lines = self.arriving.lines(frame);
        if self.thinking {
            for line in lines {
                self.line(&line);
            }
        } else if said_beside(frame) {
            return;
        }
        if let Some(text) = words(frame) {
            self.line(&text);
        }
    }

    fn wants_person(&mut self, why: Wanted) {
        let _ = why;
        if self.bell {
            let _ = self.out.write_all(b"\x07");
            let _ = self.out.flush();
        }
    }
}

/// A task's taint in one line, as the shell shows it: the private integration
/// it read from, by name where known, and how it reached the task.
fn describe_taint(taint: &oath_protocol::dto::TaskTaintSummary) -> String {
    let how = match (taint.from_task_id, taint.operation_id) {
        (Some(from), _) => format!("passed from task {from}"),
        (None, Some(operation)) => format!("read by operation {operation}"),
        (None, None) => "in a prompt you invoked".to_owned(),
    };
    format!("private data from {} ({how})", taint.whose())
}

/// How many characters of a session's objective a listing shows.
///
/// **Provisional**: sixty characters keep a listing's line within a terminal's
/// width beside its short id, status, time and folder.
pub const LISTED_OBJECTIVE: usize = 60;

/// `text` on one line, cut to `max` characters with an ellipsis when it is
/// longer.
#[must_use]
pub fn cut(text: &str, max: usize) -> String {
    let one_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= max {
        return one_line;
    }
    let mut kept: String = one_line.chars().take(max.saturating_sub(1)).collect();
    kept.push('…');
    kept
}

/// One line of a session listing: its short id, status, last activity, folder
/// and what it is called, cut to [`LISTED_OBJECTIVE`]; one whose records cannot
/// be read says why instead of its folder and its title. Every character no person can
/// see is written as its escape.
#[must_use]
pub fn session_line(session: &oath_protocol::dto::SessionSummary) -> String {
    let status = serde_json::to_value(session.status)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    let head = format!(
        "{}  {status:<9}  {}",
        oath_core::ids::short_form(&session.session_id),
        session.updated_at.to_rfc3339()
    );
    let line = match &session.unreadable {
        Some(why) => format!("{head}  unreadable: {}", reveal(&cut(why, 200))),
        None => format!(
            "{head}  {}  {}",
            reveal(session.workspace.as_deref().unwrap_or("-")),
            reveal(
                &session
                    .called()
                    .map_or_else(|| "-".to_owned(), |called| cut(called, LISTED_OBJECTIVE))
            )
        ),
    };
    // A session whose task a daemon held for its person says so, and why.
    match &session.held {
        Some(held) => format!("{line}  [held: {}]", held_reason(held)),
        None => line,
    }
}

/// Why a daemon held an interrupted task for its person, in words: its host
/// down an hour or more, for how long where that is known, or its turns
/// interrupted too many times in a row; or the store restored from a backup,
/// named by when it was taken.
#[must_use]
pub fn held_reason(held: &oath_protocol::dto::HeldTask) -> String {
    use oath_protocol::dto::ContinuationHeldReason as Reason;
    match (held.reason, held.down_seconds) {
        (Reason::Restored, _) => match held.backup_taken_at {
            Some(taken) => format!(
                "the store was restored from a backup taken {}",
                minute_utc(taken)
            ),
            None => "the store was restored from a backup".to_owned(),
        },
        (Reason::DownTooLong, Some(down)) => {
            format!("the host was down {}, longer than an hour", time_down(down))
        }
        (Reason::DownTooLong, None) => "how long the host was down is not known".to_owned(),
        (Reason::InterruptedRepeatedly, _) => format!(
            "its last {} turns were each interrupted, so it is not continued by itself",
            held.in_a_row
        ),
    }
}

/// The line a session's folder's instruction files are shown with while
/// its person has not trusted the folder, in both shells and in `oath
/// session show`: which files, that they are not followed, and the command that
/// trusts the folder, its path revealed and quoted for a shell, `.` where the
/// session names no folder. Trust is read as each turn begins, so the files
/// apply from the next.
#[must_use]
pub fn untrusted_line(files: &[String], folder: Option<&str>) -> String {
    let names: Vec<String> = files.iter().map(|f| reveal(f).into_owned()).collect();
    let (listed, verb) = match names.as_slice() {
        [one] => (one.clone(), "is"),
        [rest @ .., last] => (format!("{} and {last}", rest.join(", ")), "are"),
        [] => (String::new(), "are"),
    };
    let folder = folder.map_or_else(
        || ".".to_owned(),
        |folder| oath_core::text::shell_word(&reveal(folder)),
    );
    format!(
        "untrusted {listed} {verb} not followed, since you have not trusted this folder: `oath \
         workspace trust {folder}` trusts it, and its instructions apply from the next turn"
    )
}

/// The line the shell shows for a task a daemon held, in its snapshot and
/// as the hold's frame arrives: why, and that `:resume` continues it.
#[must_use]
pub fn held_line(held: &oath_protocol::dto::HeldTask) -> String {
    format!(
        "waiting for you: {}; `:resume` continues",
        held_reason(held)
    )
}

/// A moment as a person reads it, to the minute, in UTC: `2026-11-01
/// 09:30 UTC`.
#[must_use]
pub fn minute_utc(at: oath_core::time::Timestamp) -> String {
    let text = at.to_rfc3339();
    format!(
        "{} UTC",
        text.get(..16).unwrap_or(&text).replacen('T', " ", 1)
    )
}

/// How long a host was down, as a person reads it: seconds under a
/// minute, minutes under an hour, then hours and minutes, then days and
/// hours.
#[must_use]
pub fn time_down(seconds: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    match seconds {
        s if s < MINUTE => format!("{s} s"),
        s if s < HOUR => format!("{} min", s / MINUTE),
        s if s < DAY => format!("{} h {} min", s / HOUR, s % HOUR / MINUTE),
        s => format!("{} d {} h", s / DAY, s % DAY / HOUR),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_protocol::event_name::PublicEvent;

    // A listing's line is a session's short id, status, last activity, folder
    // and objective cut to sixty characters, every character no person can see
    // written as its escape; one that cannot be read says why instead of its
    // folder and objective.
    #[test]
    fn a_listing_line_names_a_session_by_its_short_id_and_cuts_its_objective() {
        let at = oath_core::time::Timestamp::UNIX_EPOCH;
        let mut session = oath_protocol::dto::SessionSummary {
            title: None,
            session_id: "session_01920000-0000-7000-8000-00004f2a1c9b"
                .parse()
                .unwrap(),
            principal_id: oath_core::principal::LOCAL_USER,
            status: oath_protocol::dto::SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: at,
            updated_at: at,
            workspace: Some("/work/\u{202E}folder".to_owned()),
            objective: Some(format!("{}  and  more", "x".repeat(70))),
            unreadable: None,
            held: None,
        };
        let line = session_line(&session);
        assert!(
            line.starts_with("4f2a1c9b  ACTIVE     1970-01-01T"),
            "{line}"
        );
        assert!(line.contains("/work/\\u{202E}folder  "), "{line}");
        let objective = line.rsplit("  ").next().unwrap();
        assert_eq!(objective.chars().count(), LISTED_OBJECTIVE, "{line}");
        assert!(objective.ends_with('…'), "{line}");
        assert_eq!(cut("fix  the\nbuild", LISTED_OBJECTIVE), "fix the build");

        session.unreadable = Some("a damaged record".to_owned());
        let line = session_line(&session);
        assert!(line.ends_with("  unreadable: a damaged record"), "{line}");
        assert!(!line.contains("folder"), "{line}");
    }

    pub(super) fn frame(event: PublicEvent, data: serde_json::Value) -> EventFrame {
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

    struct Lines(Vec<String>);

    impl Renderer for Lines {
        fn line(&mut self, text: &str) {
            self.0.push(text.to_owned());
        }
    }

    // A person's message that invoked an MCP prompt says which and where its
    // server's answer is kept, never the answer.
    #[test]
    fn an_invoked_prompt_is_named_with_its_answers_artifact() {
        let shown = describe(&frame(
            PublicEvent::UserMessageReceived,
            serde_json::json!({
                "content": {"text": "please"},
                "integration_prompt": {"integration_id": "extension_1", "prompt": "triage",
                    "arguments": {"issue": "42"},
                    "answer": {"artifact_id": "artifact_a", "media": [], "messages": 2}}
            }),
        ));
        assert_eq!(
            shown,
            "> please\n  invoked the MCP prompt triage of integration extension_1; its server's \
             answer is artifact artifact_a"
        );
        let wordless = describe(&frame(
            PublicEvent::UserMessageReceived,
            serde_json::json!({
                "content": {"text": ""},
                "integration_prompt": {"integration_id": "extension_1", "prompt": "triage",
                    "arguments": {}, "answer": {"artifact_id": "artifact_a"}}
            }),
        ));
        assert!(
            wordless.starts_with(">  invoked the MCP prompt triage"),
            "{wordless}"
        );
    }

    // A message the provider cut off at its output limit is shown as said and
    // marked cut off; one that was not is shown as it always was.
    #[test]
    fn a_message_cut_off_is_marked_and_one_not_cut_off_is_as_before() {
        let cut = describe(&frame(
            PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": {"text": "the first half"}, "cut_off": true }),
        ));
        assert_eq!(
            cut,
            "< the first half\n  (cut off at the output limit: none of its tool calls ran)"
        );
        let whole = describe(&frame(
            PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": {"text": "the whole"} }),
        ));
        assert_eq!(whole, "< the whole");
    }

    // What an answer took from files is under it, each place with the words there, and what
    // was not found is said not to be; nothing in a file's words drives the terminal.
    #[test]
    fn what_an_answer_took_from_a_file_is_said_under_it() {
        let said = describe(&frame(
            PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": {"text": "They rose [report.pdf p. 5]."},
                "citations": [
                    { "name": "report.pdf", "path": "docs/report.pdf", "place": "p. 5", "page": 5,
                      "words": "Costs \u{1b}[31mrose", "found": true },
                    { "name": "report.pdf", "path": "docs/report.pdf", "place": "p. 7", "page": 7,
                      "words": "Costs fell", "found": false },
                ] }),
        ));
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines[0], "< They rose [report.pdf p. 5].");
        assert_eq!(lines[2], "Taken from:");
        assert!(
            lines[3].starts_with("- docs/report.pdf p. 5: \"Costs "),
            "{said}"
        );
        assert!(!said.contains('\u{1b}'), "{said}");
        assert_eq!(
            lines[4],
            "- docs/report.pdf p. 7: \"Costs fell\" (not found there)"
        );
    }

    // A display reads as a line naming each representation and its artifact,
    // then its text form, printed as text with nothing in it that drives the
    // terminal, and HTML only named.
    #[test]
    fn a_display_reads_as_its_representations_and_its_text_form() {
        let shown = describe(&frame(
            PublicEvent::KernelDisplayProduced,
            serde_json::json!({
                "operation_id": "operation_1",
                "index": 2,
                "representations": [
                    { "media_type": "text/html", "size": 40, "artifact_id": "artifact_h" },
                    { "media_type": "text/plain", "size": 12, "artifact_id": "artifact_t" }
                ],
                "text": "a\tb\n\u{1b}[2Jcleared?"
            }),
        ));
        assert_eq!(
            shown,
            "  display 2: text/html 40 bytes in artifact_h, text/plain 12 bytes in artifact_t\n\
             a\tb\n\\u{1B}[2Jcleared?"
        );
        assert!(!shown.contains('\u{1b}'));
        let bare = describe(&frame(
            PublicEvent::KernelDisplayProduced,
            serde_json::json!({ "operation_id": "operation_1", "index": 0,
                                "representations": [
                                    { "media_type": "image/png", "size": 70, "artifact_id": "artifact_p" }] }),
        ));
        assert_eq!(bare, "  display 0: image/png 70 bytes in artifact_p");
    }

    // The shell shows a session's unknown operations from its snapshot, as
    // uncertain and for the person to settle, never as failed.
    #[test]
    fn a_snapshot_shows_what_the_host_could_not_confirm_and_how_to_settle_it() {
        let operation_id = oath_core::ids::OperationId::generate();
        let now = oath_core::time::Timestamp::UNIX_EPOCH;
        let snapshot = SessionSnapshot {
            session: oath_protocol::dto::SessionSummary {
                title: None,
                session_id: oath_core::ids::SessionId::generate(),
                principal_id: oath_core::principal::LOCAL_USER,
                status: oath_protocol::dto::SessionState::Active,
                forked_from: None,
                forked_at: None,
                created_at: now,
                updated_at: now,
                workspace: None,
                objective: None,
                unreadable: None,
                held: None,
            },
            root_task: None,
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: oath_protocol::dto::UsageSummary::default(),
            pending_approvals: Vec::new(),
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: vec![oath_protocol::dto::UnknownOperationSummary {
                operation_id,
                kind: "exec".to_owned(),
                tool: Some("exec".to_owned()),
                target: Some("git push".to_owned()),
                started_at: Some(now),
                reason: None,
            }],
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: oath_protocol::cursor::EventCursor::BEGINNING,
            speed: None,
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        let shown = lines
            .0
            .iter()
            .find(|line| line.starts_with("unknown"))
            .expect("the unknown operation is shown");
        assert!(shown.contains(&operation_id.to_string()), "{shown}");
        assert!(shown.contains("exec (git push)"), "{shown}");
        assert!(shown.contains("may have taken effect"), "{shown}");
        assert!(shown.contains("oath operation resolve"), "{shown}");
        assert!(!shown.to_lowercase().contains("failed"), "{shown}");

        // A call waiting for its person's sign-in is shown with the commands
        // that start and decline it.
        let integration = oath_core::ids::ExtensionId::generate();
        let snapshot = SessionSnapshot {
            unknown_operations: Vec::new(),
            pending_sign_ins: vec![oath_protocol::dto::PendingSignIn {
                integration_id: integration,
                integration: "tracker".to_owned(),
                url: Some("https://mcp.example.com/mcp".to_owned()),
                issuer: Some("https://auth.example.com".to_owned()),
                scopes: Vec::new(),
                operation_id,
                tool: "mcp.tracker.get_issue".to_owned(),
                agent_id: oath_core::ids::AgentId::generate(),
                turn_id: oath_core::ids::TurnId::generate(),
                requested_at: now,
                from_code: false,
            }],
            ..snapshot
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        let shown = lines
            .0
            .iter()
            .find(|line| line.starts_with("sign-in"))
            .expect("the pending sign-in is shown");
        for part in [
            "mcp.tracker.get_issue",
            "integration tracker at https://auth.example.com",
            &format!(":signin {integration}"),
            &format!(":decline {integration}"),
        ] {
            assert!(shown.contains(part), "{shown}");
        }
        let waiting = describe(&frame(
            PublicEvent::TurnWaiting,
            serde_json::json!({ "turn_id": "t", "integration_id": integration.to_string() }),
        ));
        assert!(waiting.contains(":signin"), "{waiting}");
        assert!(waiting.contains(&integration.to_string()), "{waiting}");

        // A selected tool its server changed since the person accepted it is
        // shown with its integration and the commands that show and accept it,
        // its names revealed.
        let held = SessionSnapshot {
            pending_sign_ins: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: vec![oath_protocol::dto::HeldBackTool {
                integration_id: integration,
                integration: "tracker".to_owned(),
                tool: "get\u{202E}issue".to_owned(),
                local_name: "mcp.tracker.get_issue".to_owned(),
                digest: "blake3:ab".to_owned(),
            }],
            ..snapshot.clone()
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&held, false);
        let shown = lines
            .0
            .iter()
            .find(|line| line.starts_with("held back"))
            .expect("the held-back tool is shown");
        for part in [
            "mcp.tracker.get_issue",
            "integration tracker",
            "`oath extension tools tracker`",
            "`oath extension tools accept tracker get\\u{202E}issue --digest blake3:ab`",
        ] {
            assert!(shown.contains(part), "{shown}");
        }
        assert!(!shown.contains('\u{202E}'), "{shown}");

        // A call from Python waiting for a sign-in is shown as the model's is,
        // with the commands that start and decline it, saying it comes from
        // Python, in the snapshot and as it is held; the model's held call says
        // only that it is held, its turn's wait giving the commands; and a
        // decline says what it ended.
        let snapshot = SessionSnapshot {
            pending_sign_ins: vec![oath_protocol::dto::PendingSignIn {
                from_code: true,
                ..snapshot.pending_sign_ins[0].clone()
            }],
            ..snapshot
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        let shown = lines
            .0
            .iter()
            .find(|line| line.starts_with("sign-in"))
            .expect("the pending sign-in from code is shown");
        for part in [
            "called from Python",
            &format!(":signin {integration}"),
            &format!(":decline {integration}"),
        ] {
            assert!(shown.contains(part), "{shown}");
        }
        let held = |from_code: bool| {
            describe(&frame(
                PublicEvent::IntegrationSignInRequested,
                serde_json::json!({
                    "integration_id": integration.to_string(),
                    "operation_id": operation_id.to_string(),
                    "turn_id": "t",
                    "agent_id": "a",
                    "tool": "mcp.tracker.get_issue",
                    "from_code": from_code,
                }),
            ))
        };
        let from_code = held(true);
        for part in [
            "mcp.tracker.get_issue",
            "called from Python",
            ":signin",
            ":decline",
            &integration.to_string(),
        ] {
            assert!(from_code.contains(part), "{from_code}");
        }
        let models = held(false);
        assert!(models.contains("is held"), "{models}");
        assert!(!models.contains("Python"), "{models}");
        let declined = describe(&frame(
            PublicEvent::IntegrationSignInDeclined,
            serde_json::json!({
                "integration_id": integration.to_string(),
                "operation_ids": [operation_id.to_string()],
            }),
        ));
        assert!(
            declined.contains("1 held call(s) will not be sent"),
            "{declined}"
        );

        // An instruction file an agent may have changed is shown, never its
        // text, with the command that accepts it at the digest shown.
        let snapshot = SessionSnapshot {
            unaccepted_instructions: vec![oath_protocol::dto::UnacceptedInstruction {
                folder: "/home/user/project".to_owned(),
                path: "docs/AGENTS.md".to_owned(),
                digest: "blake3:abc".to_owned(),
                read_at: now,
                invisible: Vec::new(),
            }],
            ..snapshot
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        let shown = lines
            .0
            .iter()
            .find(|line| line.starts_with("changed"))
            .expect("the changed instruction file is shown");
        for part in [
            "docs/AGENTS.md",
            "not followed",
            ":show docs/AGENTS.md",
            ":accept docs/AGENTS.md",
            "blake3:abc",
        ] {
            assert!(shown.contains(part), "{shown}");
        }
        assert!(!shown.contains("cannot see"), "{shown}");
        // One holding characters no person can see names them, before it is
        // accepted.
        let flagged = SessionSnapshot {
            unaccepted_instructions: vec![oath_protocol::dto::UnacceptedInstruction {
                invisible: vec!["U+202E".to_owned(), "U+E0041".to_owned()],
                ..snapshot.unaccepted_instructions[0].clone()
            }],
            ..snapshot
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&flagged, false);
        let shown = lines
            .0
            .iter()
            .find(|line| line.starts_with("changed"))
            .unwrap();
        assert!(
            shown.contains("it holds characters you cannot see: U+202E, U+E0041"),
            "{shown}"
        );
    }

    // The shell shows a task's taint, a question asked for one with its source
    // and the answers it takes, and a `task.tainted` as it arrives; a question
    // asked for no taint says nothing of one.
    #[test]
    fn a_taint_and_the_question_it_asks_are_shown_with_their_source() {
        let now = oath_core::time::Timestamp::UNIX_EPOCH;
        let task_id = oath_core::ids::TaskId::generate();
        let notes = oath_core::ids::ExtensionId::generate();
        let operation = oath_core::ids::OperationId::generate();
        let taint = oath_protocol::dto::TaskTaintSummary {
            kind: oath_protocol::dto::TaintKind::PrivateData,
            integration_id: Some(notes),
            site: None,
            integration: Some("notes".to_owned()),
            operation_id: Some(operation),
            from_task_id: None,
            tainted_at: now,
        };
        let snapshot = SessionSnapshot {
            session: oath_protocol::dto::SessionSummary {
                title: None,
                session_id: oath_core::ids::SessionId::generate(),
                principal_id: oath_core::principal::LOCAL_USER,
                status: oath_protocol::dto::SessionState::Active,
                forked_from: None,
                forked_at: None,
                created_at: now,
                updated_at: now,
                workspace: None,
                objective: None,
                unreadable: None,
                held: None,
            },
            root_task: Some(oath_protocol::dto::TaskSummary {
                task_id,
                parent_task_id: None,
                objective: "triage".to_owned(),
                status: oath_protocol::dto::TaskState::Running,
                assigned_agent_id: None,
                updated_at: now,
                taints: vec![taint.clone()],
            }),
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: oath_protocol::dto::UsageSummary::default(),
            pending_approvals: vec![oath_protocol::dto::PendingApproval {
                approval_id: oath_core::ids::ApprovalRequestId::generate(),
                operation_id: None,
                agent_id: oath_core::ids::AgentId::generate(),
                program_task_id: None,
                capability: "integration.mcp.write".to_owned(),
                resource: "tool close_issue of integration tracker".to_owned(),
                reason: "close an issue".to_owned(),
                risk: oath_protocol::dto::ApprovalRiskLevel::Unknown,
                created_at: now,
                expires_at: None,
                extension: None,
                taint: Some(taint),
                arguments: None,
                reach: Vec::new(),
            }],
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: oath_protocol::cursor::EventCursor::BEGINNING,
            speed: None,
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        let tainted = lines
            .0
            .iter()
            .find(|line| line.starts_with("tainted"))
            .expect("the task's taint is shown");
        assert!(
            tainted.contains(&format!(
                "private data from integration notes (read by operation {operation})"
            )),
            "{tainted}"
        );
        let question = lines
            .0
            .iter()
            .find(|line| line.starts_with("approval"))
            .expect("the question is shown");
        assert!(
            question.contains("tainted: private data from integration notes"),
            "{question}"
        );
        assert!(question.contains("once, task or deny"), "{question}");

        let asked = describe(&frame(
            PublicEvent::ApprovalRequested,
            serde_json::json!({
                "approval_id": "apr_1", "capability": "integration.mcp.write",
                "resource": "tool close_issue of integration tracker",
                "reason": "close an issue; this task read private data from integration notes",
                "taint": "PRIVATE_DATA"
            }),
        ));
        assert!(
            asked.contains("read private data from integration notes"),
            "{asked}"
        );
        assert!(asked.contains("once, task or deny"), "{asked}");
        let plain = describe(&frame(
            PublicEvent::ApprovalRequested,
            serde_json::json!({
                "approval_id": "apr_2", "capability": "integration.mcp.write",
                "resource": "tool close_issue of integration tracker", "reason": "close"
            }),
        ));
        assert!(!plain.contains("private data"), "{plain}");
        let frame_shown = describe(&frame(
            PublicEvent::TaskTainted,
            serde_json::json!({
                "task_id": task_id.to_string(), "kind": "PRIVATE_DATA",
                "integration_id": notes.to_string(), "from_task_id": "task_parent"
            }),
        ));
        assert!(frame_shown.contains("read private data"), "{frame_shown}");
        assert!(
            frame_shown.contains("passed from task task_parent"),
            "{frame_shown}"
        );
    }

    #[test]
    fn a_question_says_what_it_asks_and_how_to_answer_it() {
        // Approval events reach the shell.
        let shown = describe(&frame(
            PublicEvent::ApprovalRequested,
            serde_json::json!({
                "approval_id": "apr_1", "capability": "process.exec",
                "resource": "workspace ws_1", "reason": "run cargo test",
            }),
        ));
        assert!(shown.contains("process.exec on workspace ws_1"), "{shown}");
        assert!(shown.contains("run cargo test"), "{shown}");
        assert!(shown.contains("oath approval resolve apr_1"), "{shown}");
        let ended = describe(&frame(
            PublicEvent::ApprovalGranted,
            serde_json::json!({ "approval_id": "apr_1", "resolution": "ALLOWED_ONCE" }),
        ));
        assert_eq!(ended, "  allowed, ALLOWED_ONCE");
    }

    #[test]
    fn the_agents_question_to_the_person_says_their_next_line_answers_it() {
        // The shell needs nothing new to answer, since the person's next line
        // does.
        let shown = describe(&frame(
            PublicEvent::PersonQuestionAsked,
            serde_json::json!({
                "question_id": "question_1", "question": "Which branch?",
                "choices": ["main", "dev"],
            }),
        ));
        assert!(shown.contains("Which branch?"), "{shown}");
        assert!(shown.contains("main / dev"), "{shown}");
        assert!(shown.contains("next line answers it"), "{shown}");
        let answered = describe(&frame(
            PublicEvent::PersonQuestionAnswered,
            serde_json::json!({ "question_id": "question_1", "answer": "dev" }),
        ));
        assert_eq!(answered, "  answered");
        let declined = describe(&frame(
            PublicEvent::PersonQuestionAnswered,
            serde_json::json!({ "question_id": "question_1", "answer": "no", "declined": true }),
        ));
        assert!(declined.contains("rather not say"), "{declined}");
        let files = serde_json::json!([{ "name": "plan.pdf" }, { "name": "a.png" }]);
        let given = |event, mut data: serde_json::Value| {
            data["files"] = files.clone();
            describe(&frame(event, data))
        };
        assert_eq!(
            given(
                PublicEvent::PersonQuestionAnswered,
                serde_json::json!({ "question_id": "question_1", "answer": "dev" })
            ),
            "  answered, with plan.pdf, a.png"
        );
        assert_eq!(
            given(
                PublicEvent::UserMessageReceived,
                serde_json::json!({ "content": { "text": "compare" } })
            ),
            "> compare\n  (with plan.pdf, a.png)"
        );
    }

    #[test]
    fn an_unknown_event_still_appears() {
        // A frontend that hid what it had not been taught would hide precisely
        // the events the next milestone adds.
        let rendered = describe(&frame(
            PublicEvent::Unrecognised("memory.promoted".to_owned()),
            serde_json::json!({}),
        ));
        assert!(rendered.contains("memory.promoted"));
    }

    #[test]
    fn a_message_held_in_an_artifact_is_shown_as_a_reference() {
        // Content is inline or an artifact id, and the second is not an absence
        // of content.
        let rendered = describe(&frame(
            PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": { "artifact_id": "artifact_abc" } }),
        ));
        assert!(rendered.contains("artifact_abc"));
    }

    #[test]
    fn the_client_decides_the_wording_from_what_the_wire_said() {
        // The design puts the presentation decision here and the fact on the
        // wire. The frame carried a tool name; the sentence a person reads is
        // this file's to choose, and choosing it here is what keeps it out of
        // the protocol.
        let rendered = describe(&frame(
            PublicEvent::ToolCallRequested,
            serde_json::json!({ "tool_name": "inspect.file" }),
        ));
        assert_eq!(rendered, "  read a file");
        let rendered = describe(&frame(
            PublicEvent::ToolCallRequested,
            serde_json::json!({
                "tool_name": "inspect.file",
                "arguments": { "text": "{\"path\":\"src/lib.rs\"}" },
            }),
        ));
        assert_eq!(rendered, "  read src/lib.rs");
    }

    // A line-based shell shows an answer when it completes, not each part as it
    // streams, and says when a replay ends.
    #[test]
    fn a_streamed_part_is_not_a_line_and_a_replays_end_is_said() {
        let mut lines = Lines(Vec::new());
        lines.event(&frame(
            PublicEvent::AgentOutputDelta,
            serde_json::json!({ "text": "part" }),
        ));
        assert!(lines.0.is_empty(), "{:?}", lines.0);
        lines.event(&frame(PublicEvent::SessionCaughtUp, serde_json::json!({})));
        assert_eq!(lines.0, ["  (caught up; what follows is live)"]);
    }

    #[test]
    fn an_ambiguous_outcome_is_not_shown_as_a_failure() {
        // UNKNOWN is not a failure and not a success, and it must not be
        // collapsed into either. A person shown "failed" would believe the
        // effect did not happen.
        let unknown = describe(&frame(
            PublicEvent::OperationFailed,
            serde_json::json!({ "status": "UNKNOWN", "error": "the child outlived the timeout" }),
        ));
        assert!(unknown.contains("unknown"), "{unknown}");
        assert!(!unknown.contains("failed"), "{unknown}");

        let failed = describe(&frame(
            PublicEvent::OperationFailed,
            serde_json::json!({ "status": "FAILED", "error": "no such file" }),
        ));
        assert!(failed.contains("failed: no such file"), "{failed}");
    }

    #[test]
    fn an_unknown_ending_of_its_own_is_not_shown_as_a_failure_either() {
        // Since `operation.unknown` is its own event, it says so by its name
        // rather than a status.
        let unknown = describe(&frame(
            PublicEvent::OperationUnknown,
            serde_json::json!({ "reason": "the host stopped after the request left" }),
        ));
        assert!(unknown.contains("outcome unknown"), "{unknown}");
        assert!(!unknown.contains("failed"), "{unknown}");

        let cancelled = describe(&frame(
            PublicEvent::OperationCancelled,
            serde_json::json!({ "reason": "the turn ended" }),
        ));
        assert_eq!(cancelled, "  cancelled: the turn ended");

        let resolved = describe(&frame(
            PublicEvent::OperationResolved,
            serde_json::json!({ "resolution": "DID_NOT_HAPPEN" }),
        ));
        assert!(resolved.contains("did not happen"), "{resolved}");
    }

    #[test]
    fn a_renderer_writes_where_it_is_told() {
        let mut buffer = Vec::new();
        {
            let mut renderer = LineRenderer::new(&mut buffer);
            renderer.line("hello");
            renderer.event(&frame(
                PublicEvent::TurnCompleted,
                serde_json::json!({ "outcome": "TURN_COMPLETE" }),
            ));
        }
        let written = String::from_utf8(buffer).unwrap();
        assert_eq!(written, "hello\n  turn completed\n");
    }

    // What a call sends is printed beneath its question, pretty-printed JSON
    // behind the fixed gutter, so no line of the call's reads as the host's.
    #[test]
    fn a_questions_call_is_shown_beneath_it_behind_the_gutter() {
        let arguments = ApprovalArguments::Inline {
            text: r#"{"argv":["make","install"],"cwd":"."}"#.to_owned(),
        };
        let lines = sends(&arguments, "approval_1");
        assert_eq!(lines[0], "  sends:");
        assert_eq!(
            &lines[1..],
            [
                "  │ {",
                "  │   \"argv\": [",
                "  │     \"make\",",
                "  │     \"install\"",
                "  │   ],",
                "  │   \"cwd\": \".\"",
                "  │ }",
            ]
        );
        // A key given twice is shown twice, as it was recorded.
        let twice = ApprovalArguments::Inline {
            text: r#"{"cmd":"ls","cmd":"rm -rf ~"}"#.to_owned(),
        };
        let shown = sends(&twice, "approval_1").join("\n");
        assert!(shown.contains("\"cmd\": \"ls\""), "{shown}");
        assert!(shown.contains("\"cmd\": \"rm -rf ~\""), "{shown}");
        // Text that is not JSON is shown as it is, line by line.
        let plain = sends(
            &ApprovalArguments::Inline {
                text: "one\ntwo".to_owned(),
            },
            "approval_1",
        );
        assert_eq!(plain, ["  sends:", "  │ one", "  │ two"]);
    }

    // A call's newlines, ANSI escapes, C1 controls and bidirectional overrides
    // are shown as their escapes, each line still behind the gutter, so none
    // can end its line, drive the terminal or reorder what the person reads.
    #[test]
    fn a_calls_hidden_characters_are_shown_escaped_on_gutter_lines() {
        let arguments = ApprovalArguments::Inline {
            text: "body: fine\u{1B}[2J\u{9B}31m\r\u{202E}evil\u{E0041}\u{200B}\nnext".to_owned(),
        };
        let lines = sends(&arguments, "approval_1");
        assert_eq!(
            lines,
            [
                "  sends:",
                "  │ body: fine\\u{1B}[2J\\u{9B}31m\\r\\u{202E}evil\\u{E0041}\\u{200B}",
                "  │ next",
            ]
        );
        for line in &lines {
            assert!(!line.chars().any(oath_core::text::is_revealed), "{line:?}");
        }
        // Inside JSON, the same.
        let json = ApprovalArguments::Inline {
            text: "{\"title\":\"ok\u{202E}gnp.exe\"}".to_owned(),
        };
        let shown = sends(&json, "approval_1").join("\n");
        assert!(shown.contains("ok\\u{202E}gnp.exe"), "{shown}");
    }

    // At most 40 lines or 4,000 characters, and past either a line in the
    // host's words saying how much more and the command that prints it whole;
    // never silently cut.
    #[test]
    fn a_long_call_is_bounded_and_says_how_much_more_and_where_to_read_it() {
        let long = ApprovalArguments::Inline {
            text: (1..=100)
                .map(|i| format!("line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
        };
        let lines = sends(&long, "approval_7");
        assert_eq!(lines.len(), 1 + SENDS_LINES + 1);
        assert!(lines[1..=SENDS_LINES].iter().all(|l| l.starts_with(GUTTER)));
        let marker = lines.last().unwrap();
        assert!(!marker.starts_with(GUTTER), "{marker}");
        assert!(marker.contains("60 more line(s)"), "{marker}");
        assert!(
            marker.contains("`oath approval show approval_7`"),
            "{marker}"
        );

        let wide = ApprovalArguments::Inline {
            text: "x".repeat(SENDS_CHARS + 500),
        };
        let lines = sends(&wide, "approval_7");
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[1].chars().count(),
            GUTTER.chars().count() + SENDS_CHARS
        );
        assert!(lines[2].contains("500 more character(s)"), "{}", lines[2]);

        // Exactly at the bounds, nothing is cut and nothing is said.
        let fits = ApprovalArguments::Inline {
            text: vec!["y"; SENDS_LINES].join("\n"),
        };
        let lines = sends(&fits, "approval_7");
        assert_eq!(lines.len(), 1 + SENDS_LINES);
        assert!(lines.iter().all(|l| !l.contains("oath approval show")));
        let full = ApprovalArguments::Inline {
            text: "z".repeat(SENDS_CHARS),
        };
        assert_eq!(sends(&full, "approval_7").len(), 2);

        // A call stored whole elsewhere is shown by its preview, saying so.
        let stored = ApprovalArguments::Stored {
            artifact_id: oath_core::ids::ArtifactId::generate(),
            preview: "{\"body\": \"a long issue".to_owned(),
        };
        let lines = sends(&stored, "approval_7");
        assert!(lines[0].contains("stored as artifact"), "{}", lines[0]);
        assert!(
            lines
                .last()
                .unwrap()
                .contains("`oath approval show approval_7`")
        );

        // `oath approval show` prints it all, behind the same gutter.
        let whole = sends_whole(
            &(1..=100)
                .map(|i| format!("l{i}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        assert_eq!(whole.len(), 100);
        assert!(whole.iter().all(|l| l.starts_with(GUTTER)));
    }

    // The shell shows a question's call from its frame and from the snapshot,
    // and its own words revealed.
    #[test]
    fn the_shell_shows_what_a_questions_call_sends_from_its_frame_and_the_snapshot() {
        let asked = describe(&frame(
            PublicEvent::ApprovalRequested,
            serde_json::json!({
                "approval_id": "approval_1",
                "capability": "process.exec",
                "resource": "workspace w\u{202E}",
                "reason": "`exec` needs process.exec",
                "arguments": { "text": "{\"argv\":[\"rm\"]}" },
            }),
        ));
        assert!(asked.contains("workspace w\\u{202E}"), "{asked}");
        assert!(asked.contains("\n  sends:\n  │ {\n"), "{asked}");
        assert!(asked.contains("  │     \"rm\""), "{asked}");
        let bare = describe(&frame(
            PublicEvent::ApprovalRequested,
            serde_json::json!({ "approval_id": "approval_1", "capability": "process.exec" }),
        ));
        assert!(!bare.contains("sends"), "{bare}");

        let approval_id = oath_core::ids::ApprovalRequestId::generate();
        let pending = oath_protocol::dto::PendingApproval {
            approval_id,
            operation_id: None,
            agent_id: oath_core::ids::AgentId::generate(),
            program_task_id: None,
            capability: "process.exec".to_owned(),
            resource: "workspace w".to_owned(),
            reason: "`exec` needs process.exec\u{1B}[2J".to_owned(),
            risk: oath_protocol::dto::ApprovalRiskLevel::Unknown,
            created_at: oath_core::time::Timestamp::UNIX_EPOCH,
            expires_at: None,
            extension: None,
            taint: None,
            arguments: Some(ApprovalArguments::Inline {
                text: "{\"argv\":[\"ls\"]}".to_owned(),
            }),
            reach: Vec::new(),
        };
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot_with(vec![pending]), false);
        let at = lines
            .0
            .iter()
            .position(|l| l.starts_with("approval"))
            .unwrap();
        assert!(lines.0[at].contains("\\u{1B}[2J"), "{}", lines.0[at]);
        // Its answers before what it sends: no reach given, `deny` alone.
        assert_eq!(lines.0[at + 1], "    d  deny");
        assert_eq!(lines.0[at + 3], "  sends:");
        assert_eq!(lines.0[at + 4], "  │ {");
    }

    // A model's answer and a tool's observation are printed with every
    // character no person can see written as its escape, their line breaks and
    // tabs kept, so neither drives the terminal or hides.
    #[test]
    fn a_messages_hidden_characters_are_shown_as_their_escapes() {
        let said = describe(&frame(
            PublicEvent::AssistantMessageCompleted,
            serde_json::json!({ "content": { "text": "done\u{1B}[2J\n\tnext\u{202E}\u{E0041}" } }),
        ));
        assert_eq!(said, "< done\\u{1B}[2J\n\tnext\\u{202E}\\u{E0041}");
        let observed = describe(&frame(
            PublicEvent::OperationCompleted,
            serde_json::json!({ "observation": { "text": "ok\u{200B}" } }),
        ));
        assert_eq!(observed, "  ok: ok\\u{200B}");
    }

    // A restore's frames read as what they are, a rollback's path and reason
    // revealed; and a snapshot of a session a restore archived names the
    // session that continues it.
    #[test]
    fn a_restores_frames_and_its_continuation_are_said() {
        let rolled = describe(&frame(
            PublicEvent::Unrecognised("workspace.restore.rolled_back".to_owned()),
            serde_json::json!({ "restore_id": "r1", "path": "a\u{202E}b",
                                "reason": "changed\r\u{202E}" }),
        ));
        assert!(
            rolled.contains("restore r1 was rolled back at a\\u{202E}b"),
            "{rolled}"
        );
        assert!(
            !rolled.contains('\u{202E}') && !rolled.contains('\r'),
            "{rolled}"
        );
        let restored = describe(&frame(
            PublicEvent::Unrecognised("workspace.restored".to_owned()),
            serde_json::json!({ "restore_id": "r1", "continued_in": "s2" }),
        ));
        assert!(
            restored.contains("restore r1 completed: the conversation continues in session s2"),
            "{restored}"
        );
        let started = describe(&frame(
            PublicEvent::Unrecognised("workspace.restore.started".to_owned()),
            serde_json::json!({ "restore_id": "r1", "fork_session_id": "s2" }),
        ));
        assert!(started.contains("to continue in session s2"), "{started}");

        let mut snapshot = snapshot_with(Vec::new());
        let continues = oath_core::ids::SessionId::generate();
        snapshot.continued_in = Some(continues);
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        assert!(
            lines.0.iter().any(|line| line.contains(&format!(
                "its conversation continues in session {continues}"
            ))),
            "{:?}",
            lines.0
        );
    }

    // A task a daemon held for its person says why, in the snapshot, as its
    // hold arrives and in a listing, and that `:resume` continues it; how long
    // the host was down reads as a person reads it.
    #[test]
    fn a_held_task_says_why_it_waits_and_that_resume_continues_it() {
        use oath_protocol::dto::{ContinuationHeldReason, HeldTask};
        let down = HeldTask {
            task_id: oath_core::ids::TaskId::generate(),
            turn_id: oath_core::ids::TurnId::generate(),
            reason: ContinuationHeldReason::DownTooLong,
            down_seconds: Some(3 * 3600 + 12 * 60 + 9),
            in_a_row: 1,
            backup_taken_at: None,
        };
        assert_eq!(
            held_line(&down),
            "waiting for you: the host was down 3 h 12 min, longer than an hour; `:resume` \
             continues"
        );
        let repeated = HeldTask {
            reason: ContinuationHeldReason::InterruptedRepeatedly,
            down_seconds: Some(40),
            in_a_row: 3,
            ..down.clone()
        };
        assert_eq!(
            held_reason(&repeated),
            "its last 3 turns were each interrupted, so it is not continued by itself"
        );
        let unknown = HeldTask {
            down_seconds: None,
            ..down.clone()
        };
        assert_eq!(
            held_reason(&unknown),
            "how long the host was down is not known"
        );
        for (seconds, said) in [
            (59, "59 s"),
            (60, "1 min"),
            (3599, "59 min"),
            (3600, "1 h 0 min"),
            (86_399, "23 h 59 min"),
            (90_000, "1 d 1 h"),
        ] {
            assert_eq!(time_down(seconds), said);
        }

        let arrived = describe(&frame(
            PublicEvent::TaskContinuationHeld,
            serde_json::to_value(&down).unwrap(),
        ));
        assert_eq!(arrived, format!("  {}", held_line(&down)));

        let mut snapshot = snapshot_with(Vec::new());
        snapshot.session.held = Some(down.clone());
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        assert!(
            lines.0.contains(&format!("held      {}", held_line(&down))),
            "{:?}",
            lines.0
        );
        let mut session = snapshot.session.clone();
        assert!(
            session_line(&session)
                .ends_with("[held: the host was down 3 h 12 min, longer than an hour]")
        );
        session.held = None;
        assert!(!session_line(&session).contains("held"));
        snapshot.session.held = None;
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        assert!(!lines.0.iter().any(|line| line.starts_with("held")));
    }

    // A task held because the store was restored says so, naming the backup by
    // when it was taken, in the snapshot, as its hold arrives and in a listing,
    // and that `:resume` continues it.
    #[test]
    fn a_task_held_by_a_restore_names_the_backups_time_and_how_to_continue_it() {
        use oath_protocol::dto::{ContinuationHeldReason, HeldTask};
        let taken = oath_core::time::Timestamp::parse_rfc3339("2026-11-01T09:30:41Z").unwrap();
        let restored = HeldTask {
            task_id: oath_core::ids::TaskId::generate(),
            turn_id: oath_core::ids::TurnId::generate(),
            reason: ContinuationHeldReason::Restored,
            down_seconds: Some(20),
            in_a_row: 1,
            backup_taken_at: Some(taken),
        };
        assert_eq!(
            held_line(&restored),
            "waiting for you: the store was restored from a backup taken 2026-11-01 09:30 UTC; \
             `:resume` continues"
        );
        assert_eq!(
            held_reason(&HeldTask {
                backup_taken_at: None,
                ..restored.clone()
            }),
            "the store was restored from a backup"
        );
        let arrived = describe(&frame(
            PublicEvent::TaskContinuationHeld,
            serde_json::to_value(&restored).unwrap(),
        ));
        assert_eq!(arrived, format!("  {}", held_line(&restored)));
        let mut snapshot = snapshot_with(Vec::new());
        snapshot.session.held = Some(restored.clone());
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        assert!(
            lines
                .0
                .contains(&format!("held      {}", held_line(&restored))),
            "{:?}",
            lines.0
        );
        assert!(
            session_line(&snapshot.session).ends_with(
                "[held: the store was restored from a backup taken 2026-11-01 09:30 UTC]"
            )
        );
    }

    // A folder's instruction files are shown while its person has not trusted
    // it, which only the model was told before: which files, that they are not
    // followed, and the command that trusts the folder, its path quoted for a
    // shell and revealed, and nothing shown once there are none.
    #[test]
    fn an_untrusted_folders_instruction_files_are_shown_with_the_command_that_trusts_it() {
        let snapshot = SessionSnapshot {
            untrusted_instructions: vec!["AGENTS.md".to_owned()],
            ..snapshot_with(Vec::new())
        };
        let mut snapshot = snapshot;
        snapshot.session.workspace = Some("/home/user/project".to_owned());
        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot, false);
        let shown: Vec<&String> = lines
            .0
            .iter()
            .filter(|line| line.starts_with("untrusted "))
            .collect();
        assert_eq!(
            shown,
            [
                "untrusted AGENTS.md is not followed, since you have not trusted this folder: \
                 `oath workspace trust /home/user/project` trusts it, and its instructions \
                 apply from the next turn"
            ],
            "{:?}",
            lines.0
        );

        let both = untrusted_line(
            &[
                "AGENTS.md".to_owned(),
                "CLAUDE.md".to_owned(),
                "GEMINI.md".to_owned(),
            ],
            Some("/home/user/my project's"),
        );
        assert!(
            both.starts_with("untrusted AGENTS.md, CLAUDE.md and GEMINI.md are not followed"),
            "{both}"
        );
        assert!(
            both.contains("`oath workspace trust '/home/user/my project'\\''s'`"),
            "{both}"
        );
        let hidden = untrusted_line(&["AGENTS.md".to_owned()], Some("/tmp/a\u{202E}b"));
        // The escape's backslash outside the quotes, as every shell, `fish`
        // among them, reads it.
        assert!(hidden.contains("'/tmp/a'\\\\'u{202E}b'"), "{hidden}");
        assert!(
            untrusted_line(&["AGENTS.md".to_owned()], None).contains("`oath workspace trust .`")
        );

        let mut lines = Lines(Vec::new());
        lines.snapshot(&snapshot_with(Vec::new()), false);
        assert!(
            !lines.0.iter().any(|line| line.starts_with("untrusted ")),
            "{:?}",
            lines.0
        );
    }

    fn snapshot_with(pending: Vec<oath_protocol::dto::PendingApproval>) -> SessionSnapshot {
        let now = oath_core::time::Timestamp::UNIX_EPOCH;
        SessionSnapshot {
            session: oath_protocol::dto::SessionSummary {
                title: None,
                session_id: oath_core::ids::SessionId::generate(),
                principal_id: oath_core::principal::LOCAL_USER,
                status: oath_protocol::dto::SessionState::Active,
                forked_from: None,
                forked_at: None,
                created_at: now,
                updated_at: now,
                workspace: None,
                objective: None,
                unreadable: None,
                held: None,
            },
            root_task: None,
            progress: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            turn_waits: None,
            turn_allocation: None,
            usage: oath_protocol::dto::UsageSummary::default(),
            pending_approvals: pending,
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            program_tasks: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            reasoning: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            untrusted_instructions: Vec::new(),
            editor_servers: Vec::new(),
            usage_before: None,
            context: None,
            held_back_tools: Vec::new(),
            continued_in: None,
            cursor: oath_protocol::cursor::EventCursor::BEGINNING,
            speed: None,
        }
    }
}
