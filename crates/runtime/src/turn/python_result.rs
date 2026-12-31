//! What a Python execution's result tells the model: a bounded observation
//! of its error, value, output's tails and namespace's catalog, what its
//! code's calls joined, and where it stopped, with output that does not fit
//! stored as artifacts. Moved from `turn.rs` whole (a mechanical move; nothing
//! it does changed).

use super::*;

/// The line an execution's observation gains when a person restarted its
/// kernel `when`, while it ran, as it ended or once it had: the turn is told
/// why, and what the next kernel holds.
pub(super) fn restart_note(restart: crate::kernels::RestartAsked, when: &str) -> String {
    format!(
        "the person restarted the kernel {when}; the next python.execute starts a new kernel, {}",
        next_kernel(restart)
    )
}

/// What the next kernel holds after a person's restart, for the execution
/// it interrupted.
pub(super) fn next_kernel(restart: crate::kernels::RestartAsked) -> &'static str {
    if restart.clean {
        "with nothing restored, since they asked for a clean one"
    } else {
        "restored from the latest save"
    }
}

/// How much of each part of an execution's result reaches the model.
/// **Provisional**, inside [`crate::tools::MAX_OBSERVATION_BYTES`]: the error
/// first, because it is what the next step depends on; then the value, the
/// output's tails, and the catalog in what is left.
const PYTHON_TRACEBACK_BYTES: usize = 700;
pub(super) const PYTHON_RESULT_BYTES: usize = 300;
const PYTHON_STDOUT_BYTES: usize = 500;
const PYTHON_STDERR_BYTES: usize = 300;
const PYTHON_CATALOG_ENTRY_BYTES: usize = 100;

/// A Python execution's outcome: a bounded observation ending in the
/// namespace's catalog, with output that does not fit stored as artifacts.
#[allow(clippy::too_many_arguments)]
pub(super) fn python_outcome(
    artifacts: &Arc<dyn oath_store::artifact::ArtifactStore>,
    operation_id: OperationId,
    call: &oath_inference::contract::ToolCall,
    kernel_id: oath_core::ids::KernelId,
    execution: &Execution,
    notes: &[String],
    joined: &crate::sdk::JoinRead,
    unsaved: &std::collections::BTreeSet<&str>,
) -> RuntimeResult<ToolOutcome> {
    use oath_core::artifact::ArtifactKind;
    use std::fmt::Write as _;

    let interrupted = match execution.interrupted {
        Some(Interrupted::Timeout) => Some("it ran past its timeout"),
        Some(Interrupted::Cancelled) => Some("the turn was cancelled"),
        Some(Interrupted::Restarted) => Some("the person restarted the kernel"),
        None => None,
    };
    let mut said = format!(
        "kernel {kernel_id}: {}{}; {} host call(s)\n",
        execution.status,
        interrupted.map_or_else(String::new, |why| format!(" ({why})")),
        execution.host_calls
    );
    for note in notes {
        let _ = writeln!(said, "{}", bounded(note, 300));
    }
    // The host calls that failed, so a refusal the code caught is not read
    // as success, and what an earlier execution's thread wrote, dropped: before
    // everything the bounds below give way to.
    let calls = failed_and_late(execution);
    said.push_str(&calls);
    // What is kept after everything before the display lines, so nothing
    // after them cuts them: the evidence line [`with_evidence`] puts ahead of
    // them all, and, when the code displayed anything, the line naming where
    // every display line is listed.
    let listing = if execution.displays.is_empty() {
        0
    } else {
        crate::displays::LISTING_BYTES
    };
    let keep = EVIDENCE_LINE_BYTES + listing;
    // What the code's joins read, never cut by a note's bound, in room of
    // its own ahead of the code's error and output.
    let completed = execution.interrupted.is_none();
    let section = joined_section(
        artifacts,
        joined,
        completed,
        joined_room(said.len() + listing),
    )?;
    said.push_str(&section.text);

    let mut stored = section.artifacts.clone();
    let mut store = |text: &str, kind: ArtifactKind| -> RuntimeResult<String> {
        let artifact = artifacts.put(
            text.as_bytes(),
            oath_store::artifact::PutRequest::new(kind, "text/plain"),
        )?;
        stored.push(artifact.id);
        Ok(artifact.id.to_string())
    };
    // The error, its traceback's end and the value, each within what is
    // left once what follows them is kept: so the traceback gives way first,
    // and is whole in an artifact whenever it does.
    let result_line = execution
        .result
        .as_ref()
        .map(|result| format!("result: {}", bounded(result, PYTHON_RESULT_BYTES)));
    let after_result = result_line.as_ref().map_or(0, |line| line.len() + 1);
    if let Some((name, message, traceback)) = &execution.error {
        let line = format!("{name}: {}", bounded(message, 200));
        line_within(&mut said, &line, keep);
        if !traceback.is_empty() {
            let limit = PYTHON_TRACEBACK_BYTES.min(
                crate::tools::MAX_OBSERVATION_BYTES
                    .saturating_sub(said.len() + keep + after_result + TRACEBACK_HEADER_BYTES + 1),
            );
            let header = if traceback.len() > limit {
                let id = store(traceback, ArtifactKind::Report)?;
                format!("--- traceback, last part (whole in {id}) ---")
            } else {
                "--- traceback ---".to_owned()
            };
            line_within(&mut said, &header, keep + after_result);
            if limit > 0 {
                let _ = writeln!(said, "{}", tail(traceback, limit));
            }
        }
    }
    if let Some(line) = &result_line {
        line_within(&mut said, line, keep);
    }
    // What it displayed, a line each, after its value and before its output:
    // the model reads a display as this line under every answer so far built.
    // Its room keeps the evidence line's and, where it can, the start of the
    // output; and it is never less than the listing's line, which what came
    // before kept for it.
    let room = crate::displays::DISPLAY_BYTES
        .min(
            crate::tools::MAX_OBSERVATION_BYTES
                .saturating_sub(said.len() + EVIDENCE_LINE_BYTES + AFTER_DISPLAY_BYTES),
        )
        .max(listing)
        .min(crate::tools::MAX_OBSERVATION_BYTES.saturating_sub(said.len() + EVIDENCE_LINE_BYTES));
    let displayed = crate::displays::section(artifacts, &execution.displays, room)?;
    said.push_str(&displayed.text);
    output_lines(&mut said, execution, &mut store)?;

    let catalog = &execution.catalog;
    let _ = writeln!(said, "--- namespace: {} name(s) ---", catalog.total);
    let budget = crate::tools::MAX_OBSERVATION_BYTES;
    let mut shown = 0_u64;
    for entry in &catalog.entries {
        // The tag after the bound, so a long repr cannot cut it off.
        let line = format!(
            "{}{}",
            bounded(
                &format!("{}: {} = {}", entry.name, entry.type_name, entry.repr),
                PYTHON_CATALOG_ENTRY_BYTES,
            ),
            if entry.durable && !unsaved.contains(entry.name.as_str()) {
                ""
            } else {
                " [not saved]"
            }
        );
        // Room for this line and the count of what is left.
        if said.len() + line.len() + 40 > budget {
            break;
        }
        let _ = writeln!(said, "{line}");
        shown += 1;
    }
    if shown < catalog.total {
        let _ = writeln!(said, "… and {} more", catalog.total - shown);
    }
    stored.extend(displayed.artifacts);
    // The output and traceback stored, the execution's outcome naming them
    // not yet committed: a host killed here leaves them named by nothing,
    // which a start past the collection's grace removes.
    if !stored.is_empty() {
        oath_core::failpoint!("execution.output_stored");
    }

    Ok(ToolOutcome {
        operation_id,
        kind: call.name.clone(),
        recovery_strategy: crate::tools::recovery_for(&call.name),
        // Code stopped part way did an unknown part of its work. Code that
        // raised still ran, and its error is the result.
        status: if completed {
            OperationStatus::Completed
        } else {
            OperationStatus::Unknown
        },
        observation: bounded(&said, budget),
        // An outcome left unknown keeps no observation, so its reason
        // carries what the code's joins read, the calls that failed and
        // late output dropped, and where its output stopped.
        error: interrupted.map(|why| {
            format!(
                "interrupted: {why}{}{}{}",
                section.lines(),
                lines_of(&calls),
                where_it_stopped(execution)
            )
        }),
        artifacts: stored,
        denied: false,
        approval_required: None,
        value: None,
        error_kind: None,
        sources: Vec::new(),
        // Read with the execution's outcome, once it tells the model of
        // them: those it names, and only when it completed.
        read_messages: section.told,
        state: Vec::new(),
        evidence_authority: None,
        viewed: Vec::new(),
        spent: Vec::new(),
        needs_sign_in: false,
        taints: Vec::new(),
        to_find: Vec::new(),
    })
}

/// An execution's output, each stream's end within its bound, whole in an
/// artifact `store` keeps when it does not fit, each under a line saying
/// which it is and where the rest is.
pub(super) fn output_lines(
    said: &mut String,
    execution: &Execution,
    store: &mut impl FnMut(&str, oath_core::artifact::ArtifactKind) -> RuntimeResult<String>,
) -> RuntimeResult<()> {
    use oath_core::artifact::ArtifactKind;
    use std::fmt::Write as _;
    for (name, text, total, limit, kind) in [
        (
            "stdout",
            &execution.stdout,
            execution.stdout_total,
            PYTHON_STDOUT_BYTES,
            ArtifactKind::ProcessStdout,
        ),
        (
            "stderr",
            &execution.stderr,
            execution.stderr_total,
            PYTHON_STDERR_BYTES,
            ArtifactKind::ProcessStderr,
        ),
    ] {
        if text.trim().is_empty() {
            continue;
        }
        if total > text.len() as u64 {
            // Past what the kernel keeps: what follows is the end of the kept
            // part, from the middle of the output, not its end.
            let id = store(text, kind)?;
            let _ = writeln!(
                said,
                "--- {name}: {total} bytes, the first {} kept in {id}; the end of the kept \
                 part, and nothing after it ---",
                text.len()
            );
        } else if text.len() > limit {
            let id = store(text, kind)?;
            let _ = writeln!(said, "--- {name}, last part ({total} bytes in {id}) ---");
        } else {
            let _ = writeln!(said, "--- {name} ---");
        }
        let _ = writeln!(said, "{}", tail(text, limit));
    }

    Ok(())
}

/// How much of an execution's observation its failed host calls take: the
/// count, each named call's line and the count of the rest.
///
/// **Provisional**, inside [`crate::tools::MAX_OBSERVATION_BYTES`]: eight
/// calls' methods and the start of each error, about a quarter of the
/// observation, so a loop of refused writes leaves the error, the value and
/// the output their room.
pub(super) const PYTHON_FAILED_CALLS_BYTES: usize = 560;

/// How much of each named failed call's line the observation keeps.
/// **Provisional**: the section's bound shared by the eight it names.
pub(super) const PYTHON_FAILED_CALL_LINE_BYTES: usize = PYTHON_FAILED_CALLS_BYTES / 8;

/// How much of the end of each of an execution's streams the reason of one
/// left unknown carries, where its output stopped. **Provisional**: a few
/// lines, the last a command printed, since an outcome left unknown keeps no
/// observation.
const PYTHON_STOPPED_TAIL_BYTES: usize = 300;

/// What an execution's result says of the host calls it made that failed,
/// each its method and the start of its error's first line, the first
/// [`oath_execution::python::kernel::MAX_FAILED_CALLS_NAMED`] named and the
/// rest counted, and of the lines an earlier execution's thread wrote that
/// were dropped: each a line ending in a newline, nothing when there is
/// neither.
pub(super) fn failed_and_late(execution: &Execution) -> String {
    use std::fmt::Write as _;
    let mut said = String::new();
    let failed = execution.failed_calls.len() as u64 + execution.failed_calls_unnamed;
    if failed > 0 {
        let _ = writeln!(said, "{failed} host call(s) failed:");
        for call in &execution.failed_calls {
            let _ = writeln!(
                said,
                "  {}",
                bounded(
                    &format!("{}: {}", call.method, call.error),
                    PYTHON_FAILED_CALL_LINE_BYTES
                )
            );
        }
        if execution.failed_calls_unnamed > 0 {
            let _ = writeln!(said, "  and {} more", execution.failed_calls_unnamed);
        }
    }
    match execution.late_output_dropped {
        Some(1) => said.push_str("1 line from an earlier execution's thread was dropped\n"),
        Some(lines) => {
            let _ = writeln!(
                said,
                "{lines} lines from an earlier execution's thread were dropped"
            );
        }
        None => {}
    }
    said
}

/// `text`'s lines, each after a newline, for a reason that already holds a
/// line.
pub(super) fn lines_of(text: &str) -> String {
    text.lines().map(|line| format!("\n{line}")).collect()
}

/// Where an execution's output stopped, for the reason of one left
/// unknown, which keeps no observation: the end of each stream it wrote to,
/// after a newline; nothing for one that printed nothing.
pub(super) fn where_it_stopped(execution: &Execution) -> String {
    let mut said = String::new();
    for (name, text) in [("stdout", &execution.stdout), ("stderr", &execution.stderr)] {
        if text.trim().is_empty() {
            continue;
        }
        said.push_str(&format!(
            "\n--- {name}, the end of what it printed ---\n{}",
            tail(text, PYTHON_STOPPED_TAIL_BYTES).trim_end()
        ));
    }
    said
}

/// What the display lines of an execution's observation leave after them:
/// the start of its output and of its namespace's catalog. **Provisional.**
const AFTER_DISPLAY_BYTES: usize = 300;

/// The most the evidence line [`with_evidence`] puts after an execution's
/// first line takes: its 300 bytes, the cut's mark and its newline. What
/// comes before the lines that must not be cut keeps it.
const EVIDENCE_LINE_BYTES: usize = 300 + "…\n".len();

/// The most a traceback's header line takes, the artifact holding it whole
/// named. **Provisional**: the line is under eighty bytes.
const TRACEBACK_HEADER_BYTES: usize = 80;

/// Write `line` and its newline into `said`, cut so that `keep` bytes of
/// the observation's bound are left after them, and nothing when not even
/// the cut's mark fits.
fn line_within(said: &mut String, line: &str, keep: usize) {
    const MARK: usize = "…\n".len();
    let room = crate::tools::MAX_OBSERVATION_BYTES.saturating_sub(said.len() + keep);
    if line.len() < room {
        said.push_str(line);
        said.push('\n');
    } else if room > MARK {
        said.push_str(&bounded(line, room - MARK));
        said.push('\n');
    }
}

/// The most of an execution's observation the lines naming what its code's
/// joins read may take.
///
/// **Provisional:** under two thirds of
/// [`crate::tools::MAX_OBSERVATION_BYTES`], about five messages' lines or a
/// dozen endings, and less when what comes before it leaves less
/// ([`joined_room`]). What does not fit is never cut: a message is left
/// unread for the next context, and an ending is listed in an artifact the
/// observation names.
pub(super) const JOINED_BYTES: usize = 1200;

/// What [`joined_room`] keeps after the lines naming what the code's joins
/// read: the evidence line, which [`with_evidence`] puts before them, and a
/// line or two of the code's own error and result. **Provisional.**
const AFTER_JOINED_BYTES: usize = EVIDENCE_LINE_BYTES + 300;

/// Room kept for each line that says what did not fit.
pub(super) const JOINED_MORE_BYTES: usize = 140;

/// The room for the lines naming what the code's joins read in an
/// observation `before` bytes of which come before them: so much that they
/// are never cut by the observation's bound, at most [`JOINED_BYTES`].
pub(super) const fn joined_room(before: usize) -> usize {
    let left = crate::tools::MAX_OBSERVATION_BYTES.saturating_sub(before + AFTER_JOINED_BYTES);
    if left < JOINED_BYTES {
        left
    } else {
        JOINED_BYTES
    }
}

/// What an execution's observation says of what its code's joins read, and
/// which of the messages they showed it tells the model of.
#[derive(Debug, Default)]
pub(super) struct JoinedSection {
    /// The lines, each ending in a newline.
    pub(super) text: String,
    /// The messages named, which are read with the execution's outcome.
    pub(super) told: Vec<oath_core::ids::AgentMessageId>,
    /// The artifact listing every ending, when not all fit.
    pub(super) artifacts: Vec<oath_core::ids::ArtifactId>,
}

impl JoinedSection {
    /// The lines, each after a newline, to follow what comes before them.
    pub(super) fn lines(&self) -> String {
        self.text.lines().map(|line| format!("\n{line}")).collect()
    }
}

/// The lines naming what an execution's code's joins read, within `room`: each
/// message a join showed the code, one line each, then each child's or remote
/// task's ending, one line each under one that says what they were.
///
/// A message is named only when its line fits, and only for an execution
/// that `completed`, whose observation is kept: those are the messages read
/// with its outcome. Any other stays unread, said by a count, and the
/// model's next context shows it whole, as a direct join leaves unread what
/// it had no room for. An ending that does not fit is counted, and every
/// ending is listed in an artifact the lines name, so none is lost: the
/// turn's end does not join those children again.
pub(super) fn joined_section(
    artifacts: &Arc<dyn oath_store::artifact::ArtifactStore>,
    joined: &crate::sdk::JoinRead,
    completed: bool,
    room: usize,
) -> RuntimeResult<JoinedSection> {
    let mut section = JoinedSection::default();
    if joined.is_empty() {
        return Ok(section);
    }
    let endings_room = if joined.endings.is_empty() {
        0
    } else {
        JOINED_MORE_BYTES * 2
    };
    let mut unread = 0_usize;
    for (id, line) in &joined.messages {
        let fits = section.text.len() + line.len() + 1 + JOINED_MORE_BYTES + endings_room <= room;
        if completed && unread == 0 && fits {
            section.text.push_str(line);
            section.text.push('\n');
            section.told.push(*id);
        } else {
            unread += 1;
        }
    }
    if unread > 0 {
        section.text.push_str(&format!(
            "{unread} more message(s) the code's agents.join read are left unread{}; your next \
             context shows them whole\n",
            if completed {
                ", past the room this result keeps for them"
            } else {
                ", since this execution's outcome is unknown"
            }
        ));
    }
    if joined.endings.is_empty() {
        return Ok(section);
    }
    section.text.push_str(
        "the code's agents.join read the results of these, which reached the code, not you; \
         the turn's end does not join them again:\n",
    );
    let mut shown = 0;
    for ending in &joined.endings {
        if section.text.len() + ending.len() + 3 + JOINED_MORE_BYTES > room {
            break;
        }
        section.text.push_str(&format!("- {ending}\n"));
        shown += 1;
    }
    if shown < joined.endings.len() {
        let every: String = joined
            .endings
            .iter()
            .map(|ending| format!("{ending}\n"))
            .collect();
        let artifact = artifacts.put(
            every.as_bytes(),
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Report,
                "text/plain",
            ),
        )?;
        section.artifacts.push(artifact.id);
        section.text.push_str(&format!(
            "- and {} more, every one listed in {}\n",
            joined.endings.len() - shown,
            artifact.id
        ));
    }
    Ok(section)
}

/// The last `limit` bytes of `text`, on a character boundary.
fn tail(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut start = text.len() - limit;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

/// What an answer produced against a requested schema.
///
/// A native route's value is the `StructuredOutput` item, if there is one; its
/// text is never parsed instead, because that would be a silent downgrade. A
/// fallback route's value is parsed from the answer that ends the turn, and
/// only that one: text beside tool calls is working, not delivering. A refusal
/// is a refusal, and nothing is parsed out of it.
pub(super) fn produced(
    interpreted: &InterpretedOutput,
    mechanism: StructuredOutputMechanism,
) -> Produced {
    match mechanism {
        StructuredOutputMechanism::ProviderConstrained => interpreted
            .structured_output
            .clone()
            .map_or(Produced::Nothing, Produced::Value),
        StructuredOutputMechanism::FallbackParsed => {
            if interpreted.has_actions() || interpreted.refusal.is_some() {
                return Produced::Nothing;
            }
            match oath_inference::fallback::parse(&interpreted.assistant_text) {
                Ok(value) => Produced::Value(value),
                Err(error) => Produced::NotParseable {
                    text: interpreted.assistant_text.clone(),
                    detail: error.detail,
                },
            }
        }
    }
}
