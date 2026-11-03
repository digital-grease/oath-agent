//! Turning protocol frames into something a person can read.
//!
//! The server emits domain events and the client decides what they look like.
//! Every decision about *appearance* is in this file, and every decision about
//! *meaning* is in the protocol. A renderer that needed to know what a
//! `turn.completed` implies for the session would be reimplementing domain
//! logic in a frontend ("no app should reimplement domain logic").

use oath_protocol::dto::SessionSnapshot;
use oath_protocol::envelope::EventFrame;

/// Where the shell's output goes.
///
/// The seam a real interface replaces. It deliberately has no notion of a
/// cursor, a region, or a colour: a `Renderer` that did would make the shell's
/// logic un-testable without a terminal, and would bake in the library
/// has not chosen.
pub trait Renderer: Send {
    /// Show one line.
    fn line(&mut self, text: &str);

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
        // once, for its task, or no.
        for pending in &snapshot.pending_approvals {
            self.line(&format!(
                "approval  {} asks to allow {} on {}: {}{}",
                pending.approval_id,
                pending.capability,
                pending.resource,
                pending.reason,
                pending
                    .taint
                    .as_ref()
                    .map(|taint| format!(
                        " [tainted: {}; answer once, task or deny]",
                        describe_taint(taint)
                    ))
                    .unwrap_or_default(),
            ));
        }
        if snapshot.usage.invocations > 0 {
            self.line(&format!(
                "usage     {} in / {} out over {} invocation(s)",
                snapshot.usage.input_tokens,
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
                    .map(|target| format!(" ({target})"))
                    .unwrap_or_default(),
                unknown.operation_id,
            ));
        }
        // Its root's questions waiting for the person, whose next line
        // answers the oldest, and its processes still running, by identity
        // alone.
        for question in &snapshot.pending_questions {
            self.line(&format!(
                "question  {} {} (your next line answers it)",
                question.question_id, question.question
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
        for unaccepted in &snapshot.unaccepted_instructions {
            self.line(&format!(
                "changed   {} changed while an agent could have written it, and is not \
                 followed: read it, then `:accept {}` accepts it at {}",
                unaccepted.path, unaccepted.path, unaccepted.digest
            ));
        }
        for process in &snapshot.processes {
            self.line(&format!(
                "process   {} started by {} at {}",
                process.process_id, process.agent_id, process.started_at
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

    /// Show one event frame.
    fn event(&mut self, frame: &EventFrame) {
        // A line-based shell shows an answer whole, when its message
        // completes; each part streamed as it arrived would be a line of its
        // own.
        if frame.event == oath_protocol::event_name::PublicEvent::AgentOutputDelta {
            return;
        }
        self.line(&describe(frame));
    }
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
    let detail = match frame.event.as_str() {
        "session.user_message.received" => {
            let said = text_of(frame, "content").map(|text| format!("> {text}"));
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
        }
        "session.assistant_message.completed" => {
            text_of(frame, "content").map(|text| format!("< {text}"))
        }
        "tool.call.requested" => frame
            .data
            .get("tool_name")
            .and_then(|value| value.as_str())
            .map(|tool| format!("  tool {tool}")),
        "operation.completed" => Some(format!(
            "  ok{}",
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
                "UNKNOWN" => format!("  outcome unknown{detail}"),
                "CANCELLED" => format!("  cancelled{detail}"),
                _ => format!("  failed{detail}"),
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
        // no.
        "approval.requested" => {
            let field = |name: &str| frame.data.get(name).and_then(|value| value.as_str());
            field("capability").map(|capability| {
                format!(
                    "  asks to allow {capability} on {}: {}; answer with oath approval resolve {}{}",
                    field("resource").unwrap_or("its resource"),
                    field("reason").unwrap_or("no reason given"),
                    field("approval_id").unwrap_or("?"),
                    if field("taint").is_some() {
                        " once, task or deny: its task read private data"
                    } else {
                        ""
                    },
                )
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
                let choices: Vec<&str> = frame
                    .data
                    .get("choices")
                    .and_then(serde_json::Value::as_array)
                    .map(|choices| choices.iter().filter_map(|c| c.as_str()).collect())
                    .unwrap_or_default();
                if choices.is_empty() {
                    format!("? {question} (your next line answers it)")
                } else {
                    format!(
                        "? {question} [{}] (your next line answers it)",
                        choices.join(" / ")
                    )
                }
            })
        }
        "session.question.answered" => Some("  answered".to_owned()),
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
        "turn.completed" => frame
            .data
            .get("outcome")
            .and_then(|value| value.as_str())
            .map(|outcome| format!("  turn {outcome}")),
        _ => None,
    };
    detail.unwrap_or_else(|| format!("  {}", frame.event))
}

/// How a display reads: its index, each representation's media type, size
/// and artifact, and its text form, its control characters but newlines
/// and tabs made visible, so a display's text, which the model's code
/// wrote, cannot move the cursor or recolour the terminal.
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
        line.extend(text.chars().map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => '\u{fffd}',
            c => c,
        }));
    }
    line
}

/// A content reference's inline text, when it has one.
///
/// A message may be inline or an artifact id, and a client that assumed the
/// first would show nothing for the second.
fn text_of(frame: &EventFrame, field: &str) -> Option<String> {
    let content = frame.data.get(field)?;
    content
        .get("text")
        .and_then(|value| value.as_str())
        .map(str::to_owned)
        .or_else(|| {
            content
                .get("artifact_id")
                .and_then(|value| value.as_str())
                .map(|id| format!("[artifact {id}]"))
        })
}

/// A renderer that writes lines to a sink.
#[derive(Debug)]
pub struct LineRenderer<W> {
    out: W,
}

impl<W: std::io::Write + Send> LineRenderer<W> {
    /// Write to `out`.
    pub const fn new(out: W) -> Self {
        Self { out }
    }
}

impl<W: std::io::Write + Send> Renderer for LineRenderer<W> {
    fn line(&mut self, text: &str) {
        // A frontend that cannot write to its own terminal has nothing useful to
        // do about it, and must not take the session down over it.
        let _ = writeln!(self.out, "{text}");
        let _ = self.out.flush();
    }
}

/// A task's taint in one line, as the shell shows it: the private integration
/// it read from, by name where known, and how it reached the task.
fn describe_taint(taint: &oath_protocol::dto::TaskTaintSummary) -> String {
    let integration = taint
        .integration
        .clone()
        .unwrap_or_else(|| taint.integration_id.to_string());
    let how = match (taint.from_task_id, taint.operation_id) {
        (Some(from), _) => format!("passed from task {from}"),
        (None, Some(operation)) => format!("read by operation {operation}"),
        (None, None) => "in a prompt you invoked".to_owned(),
    };
    format!("private data from integration {integration} ({how})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_protocol::event_name::PublicEvent;

    fn frame(event: PublicEvent, data: serde_json::Value) -> EventFrame {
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
             a\tb\n\u{fffd}[2Jcleared?"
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
                session_id: oath_core::ids::SessionId::generate(),
                principal_id: oath_core::principal::LOCAL_USER,
                status: oath_protocol::dto::SessionState::Active,
                forked_from: None,
                forked_at: None,
                created_at: now,
                updated_at: now,
                workspace: None,
            },
            root_task: None,
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            usage: oath_protocol::dto::UsageSummary::default(),
            pending_approvals: Vec::new(),
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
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
            cursor: oath_protocol::cursor::EventCursor::BEGINNING,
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
            ":accept docs/AGENTS.md",
            "blake3:abc",
        ] {
            assert!(shown.contains(part), "{shown}");
        }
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
            integration_id: notes,
            integration: Some("notes".to_owned()),
            operation_id: Some(operation),
            from_task_id: None,
            tainted_at: now,
        };
        let snapshot = SessionSnapshot {
            session: oath_protocol::dto::SessionSummary {
                session_id: oath_core::ids::SessionId::generate(),
                principal_id: oath_core::principal::LOCAL_USER,
                status: oath_protocol::dto::SessionState::Active,
                forked_from: None,
                forked_at: None,
                created_at: now,
                updated_at: now,
                workspace: None,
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
            active_tasks: Vec::new(),
            agents: Vec::new(),
            current_turn_id: None,
            usage: oath_protocol::dto::UsageSummary::default(),
            pending_approvals: vec![oath_protocol::dto::PendingApproval {
                approval_id: oath_core::ids::ApprovalRequestId::generate(),
                operation_id: None,
                agent_id: oath_core::ids::AgentId::generate(),
                capability: "integration.mcp.write".to_owned(),
                resource: "tool close_issue of integration tracker".to_owned(),
                reason: "close an issue".to_owned(),
                risk: oath_protocol::dto::ApprovalRiskLevel::Unknown,
                created_at: now,
                expires_at: None,
                extension: None,
                taint: Some(taint),
                arguments: None,
            }],
            pending_memory_questions: Vec::new(),
            unread_results: Vec::new(),
            changesets: Vec::new(),
            route: None,
            route_pin: None,
            unknown_operations: Vec::new(),
            processes: Vec::new(),
            pending_questions: Vec::new(),
            pending_sign_ins: Vec::new(),
            unaccepted_instructions: Vec::new(),
            cursor: oath_protocol::cursor::EventCursor::BEGINNING,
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
        assert_eq!(rendered, "  tool inspect.file");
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
        assert_eq!(written, "hello\n  turn TURN_COMPLETE\n");
    }
}
