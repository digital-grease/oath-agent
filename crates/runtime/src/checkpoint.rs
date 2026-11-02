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
//! since it: its lists are carried forward and added to, never summarized
//! again.

use oath_cognition::context::FragmentSource;
use oath_core::checkpoint::{CheckpointBody, CheckpointHandle, ContextCheckpoint};
use oath_core::context::{ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{EventId, MemoryId, OperationId};
use oath_core::task::{Task, TaskConstraint, TaskState};

/// How many messages before the transcript tail no checkpoint covers it takes
/// to make one.
///
/// **Provisional**: enough that a short exchange does not make a checkpoint
/// every turn, few enough that what leaves the tail is soon covered.
pub const CHECKPOINT_AFTER_MESSAGES: usize = 10;

/// How much of a request a checkpoint shows. **Provisional**: enough to
/// recognize it and find it with `history.read`.
pub const REQUEST_CHARS: usize = 200;

/// How many of the latest requests a `COMPACT` rendering lists.
pub const COMPACT_REQUESTS: usize = 5;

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
        DomainEvent::UserMessageReceived(_) | DomainEvent::AssistantMessageCompleted(_)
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
        for reference in &event.artifact_refs {
            push_unique(&mut body.artifact_refs, reference.artifact_id);
        }
        match &event.payload {
            DomainEvent::UserMessageReceived(_) => push_unique(&mut body.requests, event.id),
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
/// `events` are the session's, from which a request's words and a failure's
/// gist are read; one purged or missing is shown by identity alone.
#[must_use]
pub fn fragment(
    checkpoint: &ContextCheckpoint,
    body: &CheckpointBody,
    events: &[EventEnvelope],
) -> FragmentSource {
    let by_id: std::collections::HashMap<EventId, &EventEnvelope> =
        events.iter().map(|event| (event.id, event)).collect();
    let request = |id: &EventId| match by_id.get(id).map(|e| &e.payload) {
        Some(DomainEvent::UserMessageReceived(message)) => {
            format!("{id}: {}", opening(&content_text(&message.content)))
        }
        _ => id.to_string(),
    };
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
         history.search finds what it names, and history.read reads on from any request it \
         lists.",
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
    section(
        &mut full,
        "requests",
        &body.requests.iter().map(request).collect::<Vec<_>>(),
    );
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
    let latest: Vec<String> = body
        .requests
        .iter()
        .rev()
        .take(COMPACT_REQUESTS)
        .rev()
        .map(request)
        .collect();
    section(&mut compact, "latest requests", &latest);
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

fn content_text(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn opening(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= REQUEST_CHARS {
        flat
    } else {
        format!("{}…", flat.chars().take(REQUEST_CHARS).collect::<String>())
    }
}
