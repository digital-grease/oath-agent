//! Compaction: what a context keeps of the history that leaves its transcript
//! tail.
//!
//! A checkpoint is assembled from canonical records, never written by a model:
//! the task's objective, state and constraints, and what the session's events
//! record of requests, operations, failures, files, memories and artifacts. It
//! is navigation, not evidence. Requests and failures are held by identity,
//! and their words are read from the ledger when the checkpoint is rendered,
//! so purging the history a checkpoint covers reaches what it shows.
//!
//! A checkpoint's successor is assembled from it, the records, and the events
//! since it: its lists are carried forward and added to, never summarized again.
//!
//! The person's words a checkpoint covers are no longer cut to an excerpt in it:
//! [`requests_fragment`] reads them from the ledger by identity and hands them to
//! `oath_cognition::context::requests`, which keeps them whole within a budget at
//! P2, and the checkpoint's own request list is a pointer to that fragment. Nothing
//! is migrated: the body held requests by identity before and still does.

use oath_cognition::context::FragmentSource;
use oath_cognition::context::requests::{self, Request, Words};
use oath_core::checkpoint::{CheckpointBody, CheckpointHandle, ContextCheckpoint};
use oath_core::context::{ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{ArtifactId, EventId, MemoryId, OperationId};
use oath_core::task::{Task, TaskConstraint, TaskState};

/// How many messages before the transcript tail no checkpoint covers it takes
/// to make one.
///
/// **Provisional**: enough that a short exchange does not make a checkpoint
/// every turn, few enough that what leaves the tail is soon covered.
pub const CHECKPOINT_AFTER_MESSAGES: usize = 10;

/// Whether a checkpoint is due before a compilation, and through which event.
///
/// `tail_start` is the index in `events` of the transcript tail's first
/// message; `covered` is the latest checkpoint's cut. A checkpoint is due when
/// the messages before the tail that no checkpoint covers number at least
/// [`CHECKPOINT_AFTER_MESSAGES`]; it then covers every event before the tail,
/// and the index of the last is returned.
#[must_use]
pub fn due(
    events: &[EventEnvelope],
    tail_start: usize,
    covered: Option<GlobalSeq>,
) -> Option<usize> {
    let uncovered = events[..tail_start.min(events.len())]
        .iter()
        .filter(|event| covered.is_none_or(|seq| event.global_seq > seq))
        .filter(|event| is_message(event))
        .count();
    (uncovered >= CHECKPOINT_AFTER_MESSAGES && tail_start > 0).then(|| tail_start - 1)
}

fn is_message(event: &EventEnvelope) -> bool {
    matches!(
        event.payload,
        DomainEvent::UserMessageReceived(_)
            | DomainEvent::TurnMessageReceived(_)
            | DomainEvent::AssistantMessageCompleted(_)
    )
}

/// What the records hold for a checkpoint beside the events.
#[derive(Debug, Clone, Copy)]
pub struct Records<'a> {
    /// The task worked.
    pub task: &'a Task,
    /// Its state as of the checkpoint.
    pub state: &'a TaskState,
    /// Its active runtime constraints.
    pub constraints: &'a [TaskConstraint],
    /// The `DECISION` memories the session's proposals became.
    pub decisions: &'a [MemoryId],
}

/// Assemble a checkpoint's body from its parent's, the records, and the events
/// of the range it newly covers.
#[must_use]
/// `arguments` reads a tool call's arguments, inline or from the artifact
/// they were stored in when large, so a large patch's path is found too.
pub fn assemble(
    parent: Option<&CheckpointBody>,
    range: &[EventEnvelope],
    records: Records<'_>,
    arguments: &dyn Fn(&ContentRef) -> Option<String>,
) -> CheckpointBody {
    let mut body = parent.cloned().unwrap_or_default();
    body.goal.clone_from(&records.task.objective);
    body.current_state = state_line(records.state);
    for done in &records.state.completed {
        push_unique(&mut body.completed_work, done.clone());
    }
    body.accepted_decisions = records.decisions.to_vec();
    body.active_constraints = records
        .task
        .initial_constraints
        .iter()
        .map(|term| term.text.clone())
        .chain(records.constraints.iter().map(|c| c.content.clone()))
        .fold(Vec::new(), |mut all, constraint| {
            push_unique(&mut all, constraint);
            all
        });
    body.unresolved.clone_from(&records.state.unresolved);
    body.pending_work.clone_from(&records.state.current);

    let mut patched: std::collections::HashMap<OperationId, String> =
        std::collections::HashMap::new();
    for event in range {
        for reference in event.artifact_refs.iter().filter(|r| r.is_for_agents()) {
            push_unique(&mut body.artifact_refs, reference.artifact_id);
        }
        match &event.payload {
            DomainEvent::UserMessageReceived(_) | DomainEvent::TurnMessageReceived(_) => {
                push_unique(&mut body.requests, event.id);
            }
            DomainEvent::ToolCallRequested(requested) => {
                push_unique(
                    &mut body.important_identifiers,
                    CheckpointHandle::Operation(requested.operation_id),
                );
                if requested.tool_name == "patch"
                    && let Some(path) =
                        arguments(&requested.arguments).and_then(|a| argument_path(&a))
                {
                    patched.insert(requested.operation_id, path);
                }
            }
            DomainEvent::OperationCompleted(completed) => {
                if let Some(path) = patched.remove(&completed.operation_id) {
                    push_unique(&mut body.files_changed, path);
                }
            }
            DomainEvent::OperationFailed(_)
            | DomainEvent::OperationCancelled(_)
            | DomainEvent::OperationUnknown(_) => {
                if let Some((operation_id, _, _)) = event.payload.operation_ending() {
                    push_unique(&mut body.known_failures, operation_id);
                }
            }
            DomainEvent::ProcessStarted(started) => push_unique(
                &mut body.important_identifiers,
                CheckpointHandle::Process(started.process_id),
            ),
            DomainEvent::TurnCompleted(completed) => push_unique(
                &mut body.completed_work,
                format!(
                    "turn {} ended {}, {}",
                    completed.turn_id,
                    word(&completed.status),
                    word(&completed.outcome)
                ),
            ),
            DomainEvent::MemoryCreated(created) => {
                push_unique(&mut body.memory_refs, created.memory_id);
            }
            DomainEvent::MemoryRecalled(recalled) => {
                for memory in &recalled.selected {
                    if !body.accepted_decisions.contains(memory) {
                        push_unique(&mut body.memory_refs, *memory);
                    }
                }
            }
            _ => {}
        }
    }
    body.memory_refs
        .retain(|memory| !body.accepted_decisions.contains(memory));
    body
}

/// The fragment a checkpoint is in a context: P5 historical context, the
/// lowest standing, since it is navigation and the records it repeats are
/// rendered beside it with their own.
///
/// `events` are the session's, from which a failure's gist is read; one
/// purged or missing is shown by identity alone. The person's requests are
/// not listed here: each rendering points to [`requests_fragment`]'s, which
/// holds their words.
#[must_use]
pub fn fragment(
    checkpoint: &ContextCheckpoint,
    body: &CheckpointBody,
    events: &[EventEnvelope],
) -> FragmentSource {
    let requests = (!body.requests.is_empty()).then(|| {
        format!(
            "{} of the person's messages; their words are in {}, or in the transcript tail \
             for those still in it",
            body.requests.len(),
            requests::source_ref(checkpoint.id)
        )
    });
    let failure = |operation: &OperationId| {
        let gist = events
            .iter()
            .find_map(|event| match event.payload.operation_ending() {
                Some((id, _, error)) if id == *operation => {
                    Some(error.lines().next().unwrap_or_default().to_owned())
                }
                _ => None,
            });
        match gist {
            Some(gist) if !gist.is_empty() => format!("{operation}: {gist}"),
            _ => operation.to_string(),
        }
    };

    let header = format!(
        "Checkpoint {} covers this session's history up to its transcript tail. It is \
         navigation, not evidence: the task's records shown beside it are what is true. \
         history.search finds what it names, and history.read reads on from any of the \
         person's messages it points to.",
        checkpoint.sequence
    );

    let mut full = format!("{header}\n");
    section(&mut full, "goal", std::slice::from_ref(&body.goal));
    section(
        &mut full,
        "state",
        std::slice::from_ref(&body.current_state),
    );
    section(&mut full, "constraints", &body.active_constraints);
    section(&mut full, "pending", &body.pending_work);
    section(&mut full, "unresolved", &body.unresolved);
    section(&mut full, "completed", &body.completed_work);
    section(
        &mut full,
        "decisions (memories)",
        &ids(&body.accepted_decisions),
    );
    section(&mut full, "files changed", &body.files_changed);
    section(
        &mut full,
        "failures",
        &body.known_failures.iter().map(failure).collect::<Vec<_>>(),
    );
    section(&mut full, "requests", requests.as_slice());
    section(
        &mut full,
        "operations and processes",
        &body
            .important_identifiers
            .iter()
            .map(|handle| match handle {
                CheckpointHandle::Operation(id) => id.to_string(),
                CheckpointHandle::Process(id) => id.to_string(),
            })
            .collect::<Vec<_>>(),
    );
    section(&mut full, "memories", &ids(&body.memory_refs));
    section(&mut full, "artifacts", &ids(&body.artifact_refs));

    let mut compact = format!("{header}\n");
    section(&mut compact, "goal", std::slice::from_ref(&body.goal));
    section(
        &mut compact,
        "state",
        std::slice::from_ref(&body.current_state),
    );
    section(&mut compact, "constraints", &body.active_constraints);
    section(&mut compact, "pending", &body.pending_work);
    section(&mut compact, "unresolved", &body.unresolved);
    section(&mut compact, "files changed", &body.files_changed);
    section(&mut compact, "requests", requests.as_slice());
    compact.push_str(&format!(
        "and {} request(s), {} operation(s) and process(es), {} failure(s), {} memory(ies) and {} \
         artifact(s) in all\n",
        body.requests.len(),
        body.important_identifiers.len(),
        body.known_failures.len(),
        body.accepted_decisions.len() + body.memory_refs.len(),
        body.artifact_refs.len()
    ));

    let pointer = format!(
        "Navigation, not evidence: checkpoint {} covers this session's history up to its \
         transcript tail, {} request(s), {} operation(s), {} failure(s); find them with \
         history.search.",
        checkpoint.sequence,
        body.requests.len(),
        body.important_identifiers.len(),
        body.known_failures.len()
    );

    FragmentSource::full(
        FragmentKind::Checkpoint,
        SemanticRole::Transcript,
        ContextAuthority::ExternalEvidence,
        ContextPriority::HistoricalContext,
        format!("context-checkpoint:{}", checkpoint.id),
        full,
    )
    .with_rendering(Fidelity::Compact, compact)
    .with_rendering(Fidelity::Pointer, pointer)
}

fn section(out: &mut String, title: &str, items: &[String]) {
    let items: Vec<&String> = items.iter().filter(|item| !item.is_empty()).collect();
    if items.is_empty() {
        return;
    }
    out.push_str(&format!("{title}:\n"));
    for item in items {
        out.push_str(&format!("  - {item}\n"));
    }
}

fn ids<T: std::fmt::Display>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

fn state_line(state: &TaskState) -> String {
    let mut line = word(&state.status);
    if !state.current.is_empty() {
        line.push_str(&format!("; working on: {}", state.current.join("; ")));
    }
    if !state.blocked.is_empty() {
        line.push_str(&format!("; blocked: {}", state.blocked.join("; ")));
    }
    line
}

/// A vocabulary value as the ledger writes it.
fn word<T: serde::Serialize + std::fmt::Debug>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{value:?}"))
}

fn argument_path(arguments: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(arguments)
        .ok()?
        .get("path")?
        .as_str()
        .map(str::to_owned)
}

/// The fragment of the person's words `checkpoint` covers, or nothing if
/// none is outside the transcript tail (`oath_cognition::context::requests`).
///
/// `events` are those the compilation's recent past was read from, and
/// `tail_start` the index among them of the transcript tail's first message:
/// a message at or after it is in the verbatim tail and is not repeated, and
/// `trigger`, the message that started the turn, is its P1 instruction. Each
/// message's words are read from the ledger by its identity, its own content
/// alone: never an MCP prompt's answer, which is the server's, nor what an
/// editor attached, which is evidence. A message stored as an artifact for
/// its size is read back through `read`, its first bytes at most: enough for the
/// budget, and one longer than the budget could ever hold whole, or one that cannot be
/// read, is described by its event's digest. A message not among `events` is shown by
/// identity alone.
#[must_use]
pub fn requests_fragment(
    checkpoint: &ContextCheckpoint,
    body: &CheckpointBody,
    events: &[EventEnvelope],
    tail_start: usize,
    trigger: Option<EventId>,
    read: &dyn Fn(ArtifactId, u64) -> Option<Vec<u8>>,
) -> Option<FragmentSource> {
    let position: std::collections::HashMap<EventId, usize> = events
        .iter()
        .enumerate()
        .map(|(index, event)| (event.id, index))
        .collect();
    let covered: Vec<Request> = body
        .requests
        .iter()
        .filter(|id| Some(**id) != trigger)
        .filter(|id| position.get(*id).is_none_or(|index| *index < tail_start))
        .filter_map(|id| {
            let words = match position
                .get(id)
                .and_then(|index| events[*index].payload.said_by_the_person())
            {
                Some(message) => {
                    match words_of(&message.content, read) {
                        // A message with no words of its own, an MCP prompt
                        // invoked with nothing said, has nothing to keep.
                        Words::Recorded(text) if text.trim().is_empty() => return None,
                        words => words,
                    }
                }
                _ => Words::Gone,
            };
            Some(Request {
                event_id: *id,
                words,
            })
        })
        .collect();
    requests::fragment(checkpoint.id, &covered)
}

/// The most bytes of a stored message read for the budget: four for each of
/// its characters, the most any character takes in UTF-8, and one more to
/// tell a message that is longer.
const MOST_READ: u64 = requests::BUDGET_CHARS as u64 * 4 + 1;

/// What the ledger holds of a message's words.
fn words_of(content: &ContentRef, read: &dyn Fn(ArtifactId, u64) -> Option<Vec<u8>>) -> Words {
    match content {
        ContentRef::Inline { text, .. } => Words::Recorded(text.clone()),
        ContentRef::Artifact {
            artifact_id,
            digest_text,
            ..
        } => match read(*artifact_id, MOST_READ) {
            Some(bytes) if (bytes.len() as u64) < MOST_READ => match String::from_utf8(bytes) {
                Ok(text) => Words::Recorded(text),
                Err(_) => Words::Opening(digest_text.clone()),
            },
            _ => Words::Opening(digest_text.clone()),
        },
    }
}
