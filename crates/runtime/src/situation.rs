//! Gathering what the compiler is given.
//!
//! `build_situation`, input list. The loop gathers; `oath_cognition` selects.
//! Keeping the two apart is what lets a context assertion be written against a
//! fixed input rather than against a database.
//!
//! # The transcript is a projection
//!
//! And the first non-negotiable invariant: the transcript is not canonical task
//! state, it is a projection over the events associated with the session. So
//! the transcript tail here is *read from the ledger* rather than carried in
//! memory between turns. A restarted process produces the same tail, which is
//! the whole point.

use oath_cognition::context::FragmentSource;
use oath_core::context::{ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole};
use oath_core::event::{ContentRef, CutBy, DomainEvent, EventType};
use oath_core::ids::{EventId, SessionId};
use oath_core::task::{Task, TaskConstraint, TaskState};
use oath_store::{EventQuery, EventStore, StoreResult};

/// How many prior messages the transcript tail carries under the built-in
/// harness policy; a host's is its policy's `transcript_tail_messages`.
///
/// **Provisional.** The design asks for a "recent transcript tail" and fixes no
/// length. Twenty messages is a few rounds of conversation, and the tail is P4
/// material the compiler drops first under pressure, so the number bounds work
/// rather than deciding what survives.
pub const TRANSCRIPT_TAIL_MESSAGES: usize = oath_core::harness::HarnessPolicy::BUILTIN
    .context
    .transcript_tail_messages as usize;

/// How many prior messages a compacted context's tail carries, when a
/// context did not fit and the usual tail is `tail`: a quarter of it, and
/// at least one, everything before it covered by a checkpoint made then.
///
/// **Provisional**: short enough to free most of what the tail held, long
/// enough to keep the last exchange or two whole.
#[must_use]
pub const fn compacted_tail(tail: usize) -> usize {
    let quarter = tail / 4;
    if quarter == 0 { 1 } else { quarter }
}

/// One prior message, as the transcript projects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptEntry {
    /// Who said it.
    pub speaker: &'static str,
    /// What was said, or a bounded digest when it lives in an artifact.
    pub text: String,
}

/// Read the recent conversational tail for a session, from its own events.
///
/// Its own, not its history: the tail a curator extracts memories from is
/// what was said in this session, so a fork does not learn again what its
/// parent said before the cut. A compilation reads the history, as [`recent`]
/// does.
///
/// `exclude` drops the event that triggered this turn: the current instruction
/// is already a P1 fragment of its own, and having it appear twice would spend
/// budget saying the same thing at two different priorities.
///
/// # Errors
///
/// Returns [`oath_store::StoreError`] if the ledger cannot be read.
pub fn transcript_tail(
    events: &dyn EventStore,
    session_id: SessionId,
    exclude: Option<EventId>,
) -> StoreResult<Vec<TranscriptEntry>> {
    let mut entries = Vec::new();
    let all = events.read(&EventQuery::for_session(session_id))?;
    let since = SaidSince::of(&all);
    for envelope in &all {
        entries.extend(since.at(envelope).map(|(_, entry)| entry));
        if Some(envelope.id) == exclude {
            continue;
        }
        let entry = match &envelope.payload {
            DomainEvent::UserMessageReceived(message) => TranscriptEntry {
                speaker: "user",
                text: render_message(message),
            },
            DomainEvent::AssistantMessageCompleted(message) => TranscriptEntry {
                speaker: "assistant",
                text: assistant_text(message),
            },
            _ => continue,
        };
        entries.push(entry);
    }
    if entries.len() > TRANSCRIPT_TAIL_MESSAGES {
        entries.drain(..entries.len() - TRANSCRIPT_TAIL_MESSAGES);
    }
    Ok(entries)
}

/// [`transcript_tail`], of what was said outside `undone` alone: what the
/// undos that took the session back kept, before each one's cut, and what
/// was said after its completion, once the session's person brought it
/// back; never the turns they undid, which a consolidation never reads.
///
/// # Errors
///
/// As [`transcript_tail`].
pub fn transcript_tail_kept(
    events: &dyn EventStore,
    session_id: SessionId,
    undone: &[oath_store::repository::memory::UndoneSpan],
) -> StoreResult<Vec<TranscriptEntry>> {
    let mut entries = Vec::new();
    let all = without_declined(events.read(&EventQuery::for_session(session_id))?);
    let since = SaidSince::of(&all);
    for envelope in &all {
        entries.extend(since.at(envelope).map(|(_, entry)| entry));
        if undone.iter().any(|span| span.covers(envelope.global_seq)) {
            continue;
        }
        let entry = match &envelope.payload {
            DomainEvent::UserMessageReceived(message) => TranscriptEntry {
                speaker: "user",
                text: render_message(message),
            },
            DomainEvent::AssistantMessageCompleted(message) => TranscriptEntry {
                speaker: "assistant",
                text: assistant_text(message),
            },
            _ => continue,
        };
        entries.push(entry);
    }
    if entries.len() > TRANSCRIPT_TAIL_MESSAGES {
        entries.drain(..entries.len() - TRANSCRIPT_TAIL_MESSAGES);
    }
    Ok(entries)
}

/// What a person said to a session's turns as they worked, where a transcript shows it: once its
/// turn's model was given it, since what the model said before that was said without it; or,
/// where none was, when it was said.
struct SaidSince<'e> {
    messages: std::collections::HashMap<EventId, &'e oath_core::event::UserMessageReceived>,
    /// What they took back before any model was given it, which is shown nowhere.
    unsaid: std::collections::HashSet<EventId>,
    heard: std::collections::HashSet<EventId>,
}

impl<'e> SaidSince<'e> {
    fn of(all: &'e [oath_core::event::EventEnvelope]) -> Self {
        Self {
            messages: all
                .iter()
                .filter_map(|event| match &event.payload {
                    DomainEvent::TurnMessageReceived(said) => Some((event.id, &said.message)),
                    _ => None,
                })
                .collect(),
            unsaid: crate::session::taken_back_unheard(all),
            heard: crate::session::heard_in(all),
        }
    }

    /// What is shown at `event`, each by the event it was recorded in.
    fn at(
        &self,
        event: &oath_core::event::EventEnvelope,
    ) -> impl Iterator<Item = (EventId, TranscriptEntry)> {
        let shown: Vec<EventId> = match &event.payload {
            DomainEvent::TurnMessageHeard(given) => given.messages.clone(),
            DomainEvent::TurnMessageReceived(_)
                if !self.heard.contains(&event.id) && !self.unsaid.contains(&event.id) =>
            {
                vec![event.id]
            }
            _ => Vec::new(),
        };
        shown
            .into_iter()
            .filter_map(|id| {
                Some((
                    id,
                    TranscriptEntry {
                        speaker: "user",
                        text: render_message(self.messages.get(&id)?),
                    },
                ))
            })
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// What the transcript says of an assistant message: its text, marked where it
/// was cut off, so the model reads it as the clients show it.
fn assistant_text(message: &oath_core::event::AssistantMessageCompleted) -> String {
    marked(render_content(&message.content), message)
}

/// `text`, what `message` says, marked where it was cut off.
pub(crate) fn marked(
    text: String,
    message: &oath_core::event::AssistantMessageCompleted,
) -> String {
    let by = match message.cut() {
        None => return text,
        Some(CutBy::OutputLimit) => "at the output limit",
        Some(CutBy::ContextWindow) => "where it filled the window",
        Some(CutBy::CallFailed) => "where its call failed",
        Some(CutBy::PersonSpoke) => "where the person spoke",
    };
    format!("{text}\n[this answer was cut off {by}; none of its tool calls ran]")
}

/// What the recent past holds for a compilation: the transcript tail, and the
/// results of the tools earlier turns ran while it was being said.
#[derive(Debug, Clone, Default)]
pub struct Recent {
    /// The tail, as [`transcript_tail`] gives it.
    pub tail: Vec<TranscriptEntry>,
    /// Each result of a tool call an earlier turn's model made, recorded since
    /// the tail's first message, in order. Results from before the tail are a
    /// checkpoint's to cover, and `history.*`'s to page back in.
    pub results: Vec<crate::observation::Observation>,
    /// Where the tail begins among the events it was read from: the index of
    /// its first message, or their count when there is none. What a checkpoint
    /// covers is everything before it.
    pub tail_start: usize,
}

/// Read the transcript tail and the earlier turns' results within it, in one
/// pass over the session's history: a fork's lineage, its parent's events
/// up to the cut and then its own.
///
/// `exclude` is as for [`transcript_tail`]; `current` is the turn being
/// compiled for, whose own results the loop carries itself.
///
/// # Errors
///
/// Returns [`oath_store::StoreError`] if the ledger cannot be read.
pub fn recent(
    events: &dyn EventStore,
    session_id: SessionId,
    exclude: Option<EventId>,
    current: Option<oath_core::ids::TurnId>,
) -> StoreResult<Recent> {
    let all = events.read_history(session_id, None, None)?;
    Ok(recent_from(
        &all,
        exclude.as_slice(),
        current,
        TRANSCRIPT_TAIL_MESSAGES,
    ))
}

/// What the model wrote beside its calls in `turn`, whose own calls it was
/// written with stand in the turn, not in the transcript: each message, with
/// which of the turn's model calls wrote it, counted from 0 as they started. Of
/// the answers `answered` names alone, those whose calls the turn still holds a
/// result of; and none cut off, whose calls none ran, but one cut off where its
/// person spoke, whose words stand after it.
#[must_use]
pub fn words_beside<'e>(
    all: &'e [oath_core::event::EventEnvelope],
    turn: oath_core::ids::TurnId,
    answered: &std::collections::BTreeSet<u32>,
) -> Vec<(
    u32,
    EventId,
    &'e oath_core::event::AssistantMessageCompleted,
)> {
    let mut started = 0_u32;
    let mut found = Vec::new();
    for envelope in all.iter().filter(|event| event.turn_id == Some(turn)) {
        match &envelope.payload {
            DomainEvent::InferenceInvocationStarted(_) => started = started.saturating_add(1),
            DomainEvent::AssistantMessageCompleted(message)
                if message
                    .cut()
                    .is_none_or(|by| by == oath_core::event::CutBy::PersonSpoke) =>
            {
                if let Some(response) = started.checked_sub(1).filter(|at| answered.contains(at)) {
                    found.push((response, envelope.id, message));
                }
            }
            _ => {}
        }
    }
    found
}

/// As [`recent`], over a session's events already read, oldest first, with a
/// tail of at most `tail_messages`, without the messages `exclude` names.
#[must_use]
pub fn recent_from(
    all: &[oath_core::event::EventEnvelope],
    exclude: &[EventId],
    current: Option<oath_core::ids::TurnId>,
    tail_messages: usize,
) -> Recent {
    let mut messages: Vec<(usize, TranscriptEntry)> = Vec::new();
    let since = SaidSince::of(all);
    for (index, envelope) in all.iter().enumerate() {
        if exclude.contains(&envelope.id) {
            continue;
        }
        // What was said to the turn compiled for stands in it, where it was said.
        if envelope.turn_id != current || current.is_none() {
            messages.extend(
                since
                    .at(envelope)
                    .filter(|said| !exclude.contains(&said.0))
                    .map(|(_, entry)| (index, entry)),
            );
        }
        let entry = match &envelope.payload {
            // Where a model declined, in place of what was asked and what came
            // of it ([`without_declined`]).
            DomainEvent::TurnCompleted(completed)
                if completed.outcome == oath_core::session::LoopOutcome::Refused =>
            {
                TranscriptEntry {
                    speaker: "host",
                    text: DECLINED_NOTE.to_owned(),
                }
            }
            DomainEvent::UserMessageReceived(message) => TranscriptEntry {
                speaker: "user",
                text: render_message(message),
            },
            DomainEvent::AssistantMessageCompleted(message) => TranscriptEntry {
                speaker: "assistant",
                text: assistant_text(message),
            },
            // A root's question to its person and their answer are said
            // between them, as a prompt and its reply are, and later turns
            // are shown them so. The turn that asked is shown the answer as its
            // call's result instead.
            DomainEvent::PersonQuestionAsked(asked) if envelope.turn_id != current => {
                TranscriptEntry {
                    speaker: "assistant",
                    text: crate::questions::as_asked(
                        asked.question_id,
                        &asked.question,
                        &asked.choices,
                    ),
                }
            }
            DomainEvent::PersonQuestionAnswered(answered) if envelope.turn_id != current => {
                TranscriptEntry {
                    speaker: "user",
                    text: format!(
                        "{}{}",
                        crate::questions::as_answered(answered.question_id, &answered.answer),
                        given_note(&answered.files)
                    ),
                }
            }
            // What became of a change of settings it proposed, which its person
            // answers when they will, in no turn of its.
            payload => match crate::proposals::what_became(payload) {
                Some(text) => TranscriptEntry {
                    speaker: "host",
                    text,
                },
                None => continue,
            },
        };
        messages.push((index, entry));
    }
    if messages.len() > tail_messages {
        messages.drain(..messages.len() - tail_messages);
    }
    let from = messages.first().map_or(all.len(), |(index, _)| *index);

    let mut names = std::collections::HashMap::new();
    let mut results = Vec::new();
    for envelope in &all[from..] {
        if envelope.turn_id.is_none() || envelope.turn_id == current {
            continue;
        }
        let artifacts = || {
            envelope
                .artifact_refs
                .iter()
                .map(|reference| reference.artifact_id)
                .collect()
        };
        match &envelope.payload {
            DomainEvent::ToolCallRequested(requested) => {
                names.insert(requested.operation_id, requested.tool_name.clone());
            }
            // Only the results of calls the model made: an operation with no
            // tool call before it, a Python execution's SDK call for one, is
            // part of its execution's result, not a result of its own.
            DomainEvent::OperationCompleted(completed) => {
                let Some(tool) = names.get(&completed.operation_id).cloned() else {
                    continue;
                };
                results.push(crate::observation::Observation {
                    tool,
                    operation_id: completed.operation_id,
                    text: render_content(&completed.observation),
                    artifacts: artifacts(),
                    shown: crate::session::shown_by(&envelope.artifact_refs),
                    sources: completed.sources.clone(),
                    failed: false,
                    evidence: completed.evidence_authority,
                    image: None,
                    carried: true,
                    notes: Vec::new(),
                    asked: None,
                    after: None,
                });
            }
            // Failed, cancelled or unknown, each said as the host said it.
            payload => {
                let Some((operation_id, _, error)) = payload.operation_ending() else {
                    continue;
                };
                let Some(tool) = names.get(&operation_id).cloned() else {
                    continue;
                };
                results.push(crate::observation::Observation {
                    tool,
                    operation_id,
                    text: error.to_owned(),
                    artifacts: artifacts(),
                    shown: Vec::new(),
                    sources: Vec::new(),
                    failed: true,
                    evidence: None,
                    image: None,
                    carried: true,
                    notes: Vec::new(),
                    asked: None,
                    after: None,
                });
            }
        }
    }
    Recent {
        tail: messages.into_iter().map(|(_, entry)| entry).collect(),
        results,
        tail_start: from,
    }
}

/// What names the files a person gave in what a later turn is shown of it.
fn given_note(files: &[oath_core::event::GivenFile]) -> String {
    if files.is_empty() {
        return String::new();
    }
    let named: Vec<String> = files
        .iter()
        .map(|file| format!("{} ({})", file.name, file.artifact_id))
        .collect();
    format!(
        "\n[the person gave with it: {}; look at one again with artifact.view, or read text \
         with artifact.read]",
        named.join(", ")
    )
}

/// A person's message as the transcript shows it: its words, and the files
/// their editor attached to it by URI and artifact, since what an earlier
/// message attached is not compiled again.
fn render_message(message: &oath_core::event::UserMessageReceived) -> String {
    let mut text = render_content(&message.content);
    if !message.attachments.is_empty() {
        let named: Vec<String> = message
            .attachments
            .iter()
            .map(|a| format!("{} ({})", a.uri, a.artifact_id))
            .collect();
        text.push_str(&format!(
            "\n[the editor attached: {}; read one with artifact.read]",
            named.join(", ")
        ));
    }
    text.push_str(&given_note(&message.files));
    // An MCP prompt the person invoked with it: the server's answer is
    // compiled whole only for the turn it started, and later turns are
    // shown it as the server's words.
    if let Some(note) = crate::integration_prompts::transcript_note(message) {
        text.push('\n');
        text.push_str(&note);
    }
    text
}

pub(crate) fn render_content(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        // What reaches context is the bounded observation, not the artifact.
        // Fetching the whole thing to render a transcript line would defeat the
        // reason it was externalized.
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

/// The system policy fragment (P0).
///
/// Policy is never omitted for ordinary budgeting, grants nothing — "Even P0
/// system text does not replace the Capability Broker's enforcement."
#[must_use]
pub fn policy_fragment(text: &str) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::Policy,
        SemanticRole::SystemPolicy,
        ContextAuthority::AdminSystemPolicy,
        ContextPriority::Policy,
        "policy:system",
        text,
    )
    .stable()
}

/// The current user instruction (P1).
#[must_use]
pub fn instruction_fragment(text: &str) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::UserIntent,
        SemanticRole::CurrentUser,
        ContextAuthority::CurrentUserInstruction,
        ContextPriority::CurrentIntent,
        "turn:instruction",
        text,
    )
}

/// A child agent's current intent (P1): its task contract, rendered.
///
/// Never a person's instruction: a parent model's words are rendered with the
/// semantic role `AGENT_CONTRACT` and the context authority
/// `ACTIVE_TASK_STATE`, below `CURRENT_USER_INSTRUCTION`. It is current intent,
/// so it keeps P1.
#[must_use]
pub fn contract_intent_fragment(text: &str) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::TaskState,
        SemanticRole::AgentContract,
        ContextAuthority::ActiveTaskState,
        ContextPriority::CurrentIntent,
        "turn:contract",
        text,
    )
}

/// The task's responsibility contract (P2).
///
/// A separate fragment from [`state_fragment`], because the contract and the
/// execution state to stay separate inputs. They share a [`FragmentKind`]
/// because that vocabulary says what a fragment is to the compiler and both are
/// task material of the same standing; what keeps them apart is that they are
/// two fragments from two records, distinguishable by `source_ref`.
#[must_use]
pub fn contract_fragment(task: &Task) -> FragmentSource {
    let mut text = format!("objective: {}\n", task.objective);
    if let Some(deliverable) = &task.deliverable {
        text.push_str(&format!("deliverable: {deliverable}\n"));
    }
    if !task.success_criteria.is_empty() {
        text.push_str("success criteria:\n");
        for criterion in &task.success_criteria {
            text.push_str(&format!("  - {criterion}\n"));
        }
    }
    // The terms the person did not set, a policy's refusal carried in and a
    // term whose origin is not known: the person's stand in their own
    // fragment, above the project's.
    let agreed: Vec<&str> = task
        .initial_constraints
        .iter()
        .filter(|term| !term.is_persons())
        .map(|term| term.text.as_str())
        .collect();
    if !agreed.is_empty() {
        text.push_str("constraints agreed at assignment:\n");
        for constraint in agreed {
            text.push_str(&format!("  - {constraint}\n"));
        }
    }
    // The model is told the schema whichever route answers. A native route also
    // receives it as the constraint; a fallback route has no other channel.
    if let Some(schema) = &task.result_schema {
        text.push_str(
            "result schema (JSON Schema Draft 2020-12). Deliver one JSON value that satisfies \
             it; if you answer in text, the whole answer, or exactly one fenced code block \
             in it, must be that value:\n",
        );
        text.push_str(&format!("  {schema}\n"));
    }
    text.push_str(&format!("contract version: {}\n", task.contract_version));

    FragmentSource::full(
        FragmentKind::TaskState,
        SemanticRole::TaskState,
        ContextAuthority::ActiveTaskState,
        ContextPriority::Anchors,
        format!("task:{}/contract", task.id),
        text,
    )
    .stable()
}

/// The task's execution state (P2).
///
/// Structured task state is authoritative context and must not be reconstructed
/// from a transcript that paraphrases it.
#[must_use]
pub fn state_fragment(state: &TaskState) -> FragmentSource {
    let mut text = format!(
        "task: {}\nstatus: {:?}\ntask-state version: {} (quote both as `task_id` and \
         `expected_task_state_version` when calling task.update)\n",
        state.task_id, state.status, state.version
    );
    for (label, items) in [
        ("completed", &state.completed),
        ("in progress", &state.current),
        ("blocked", &state.blocked),
        ("active files", &state.active_files),
        ("active symbols", &state.active_symbols),
        ("unresolved", &state.unresolved),
    ] {
        if !items.is_empty() {
            text.push_str(&format!("{label}:\n"));
            for item in items {
                text.push_str(&format!("  - {item}\n"));
            }
        }
    }

    FragmentSource::full(
        FragmentKind::TaskState,
        SemanticRole::TaskState,
        ContextAuthority::ActiveTaskState,
        ContextPriority::Anchors,
        format!("task:{}/state", state.task_id),
        text,
    )
}

/// The runtime constraints in force that are not the person's (P2), or
/// nothing if none are: a policy rule's refusals.
///
/// The active runtime constraints must be rendered into compiled context and
/// survive compaction intact, because a constraint that exists only in a
/// summarized transcript has been lost. Rendered at the same priority as the
/// task state, and never folded into the contract fragment: these were
/// discovered while working, not agreed at assignment. A person's refusal,
/// `USER_EXPLICIT`, is in [`user_constraints_fragment`] instead, at their own
/// standing.
#[must_use]
pub fn constraints_fragment(constraints: &[TaskConstraint]) -> Option<FragmentSource> {
    let others: Vec<&TaskConstraint> = constraints.iter().filter(|c| !c.is_persons()).collect();
    let first = others.first()?;
    let mut text = String::from(
        "constraints discovered while working (binding; do not pursue the same effect \
         by another route):\n",
    );
    for constraint in &others {
        text.push_str(&format!("  - {}\n", constraint.content));
    }
    Some(FragmentSource::full(
        FragmentKind::TaskConstraint,
        SemanticRole::TaskState,
        ContextAuthority::ActiveTaskState,
        ContextPriority::Anchors,
        format!("task:{}/constraints", first.task_id),
        text,
    ))
}

/// The constraints the person set for `task` (P2, `USER_CONSTRAINT`), or
/// nothing if they set none: its contract's terms whose origin is the
/// person's, and the person's refusals among `active`, its active recorded
/// constraints. Compiled in every turn of the task, a root's and a child's,
/// from the records, so it survives compaction and a change of route.
#[must_use]
pub fn user_constraints_fragment(task: &Task, active: &[TaskConstraint]) -> Option<FragmentSource> {
    oath_cognition::context::user_constraints::fragment(task.id, &task.initial_constraints, active)
}

/// A bounded observation from a tool (P3).
///
/// A tool result is evidence, never instruction authority. The design forbids a
/// renderer promoting it, and it can only be held to that because the fragment
/// says what it is.
#[must_use]
pub fn observation_fragment(source_ref: impl Into<String>, text: &str) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::ToolObservation,
        SemanticRole::ToolObservation,
        ContextAuthority::ExternalEvidence,
        ContextPriority::WorkingSet,
        source_ref,
        text,
    )
    .with_evidence(oath_core::authority::EvidenceAuthority::ToolDirectObservation)
}

/// The host's note on the model's last answer, one it could not take: an
/// observation of the host's in the recent tail's class, gathered last, so it
/// follows the transcript that holds the answer and is appended at the end of
/// what the compiled input carries of the past, the prefix cached from the call
/// before kept.
#[must_use]
pub fn answer_note(source_ref: impl Into<String>, text: &str) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::ToolObservation,
        SemanticRole::ToolObservation,
        ContextAuthority::ExternalEvidence,
        ContextPriority::RecentTail,
        source_ref,
        text,
    )
    .with_evidence(oath_core::authority::EvidenceAuthority::ToolDirectObservation)
}

/// The children a session's ledger records admitting: every agent with a
/// parent.
#[must_use]
pub fn children_in(
    all: &[oath_core::event::EventEnvelope],
) -> std::collections::HashSet<oath_core::ids::AgentId> {
    all.iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::AgentAdmitted(admitted) if admitted.parent_agent_id.is_some() => {
                Some(admitted.agent_id)
            }
            _ => None,
        })
        .collect()
}

/// The part of a session's ledger that is `agent`'s own past, the part its
/// context is compiled: a child's own events and nothing else, so it never
/// reads its parent's transcript; and for the root, every event no child wrote,
/// since what a child did reaches its parent only as the result it returns, and
/// what its person took back before a model was given it is in none.
#[must_use]
pub fn own_events(
    all: &[oath_core::event::EventEnvelope],
    agent: oath_core::ids::AgentId,
) -> Vec<oath_core::event::EventEnvelope> {
    let children = children_in(all);
    if children.contains(&agent) {
        all.iter()
            .filter(|event| event.agent_id == Some(agent))
            .cloned()
            .collect()
    } else {
        crate::session::as_it_stands(
            all.iter()
                .filter(|event| {
                    event
                        .agent_id
                        .is_none_or(|writer| !children.contains(&writer))
                })
                .cloned()
                .collect(),
        )
    }
}

/// What stands in a transcript for a turn whose model declined.
pub const DECLINED_NOTE: &str = "[a model declined what the person asked here; what they asked and \
     what that turn read are left out, and what it had changed stays changed]";

/// The turns of `all` that ended with a model declining, and the messages that
/// began them.
fn declined_in(
    all: &[oath_core::event::EventEnvelope],
) -> (
    std::collections::HashSet<oath_core::ids::TurnId>,
    std::collections::HashSet<EventId>,
) {
    let turns: std::collections::HashSet<_> = all
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnCompleted(completed)
                if completed.outcome == oath_core::session::LoopOutcome::Refused =>
            {
                Some(completed.turn_id)
            }
            _ => None,
        })
        .collect();
    let began = all
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnStarted(started) if turns.contains(&started.turn_id) => {
                Some(started.trigger_event_id)
            }
            _ => None,
        })
        .collect();
    (turns, began)
}

/// `all` without what a model declined: of each turn that ended refused, what
/// its person asked, what was said in it and what its calls returned. A
/// conversation that still holds what was declined is declined again, as the
/// providers say, so every later turn would be; the turn's end stays, which the
/// transcript shows as [`DECLINED_NOTE`] in their place. The ledger keeps all
/// of it, and so do its person's screen and the history an agent may search.
#[must_use]
pub fn without_declined(
    all: Vec<oath_core::event::EventEnvelope>,
) -> Vec<oath_core::event::EventEnvelope> {
    let (turns, began) = declined_in(&all);
    if turns.is_empty() {
        return all;
    }
    // Of what was said to a turn as it worked, what its model was given.
    let heard = crate::session::heard_in(&all);
    all.into_iter()
        .filter(|event| {
            !(began.contains(&event.id)
                || heard.contains(&event.id)
                    && event.turn_id.is_some_and(|turn| turns.contains(&turn))
                || event.turn_id.is_some_and(|turn| turns.contains(&turn))
                    && matches!(
                        event.payload,
                        DomainEvent::UserMessageReceived(_)
                            | DomainEvent::TurnMessageHeard(_)
                            | DomainEvent::AssistantMessageCompleted(_)
                            | DomainEvent::PersonQuestionAsked(_)
                            | DomainEvent::PersonQuestionAnswered(_)
                            | DomainEvent::ToolCallRequested(_)
                            | DomainEvent::OperationCompleted(_)
                            | DomainEvent::OperationFailed(_)
                            | DomainEvent::OperationCancelled(_)
                            | DomainEvent::OperationUnknown(_)
                    ))
        })
        .collect()
}

/// `task`'s record as a turn is shown it, its objective left out where it is
/// the words of a request a model declined: a session's first prompt, cut
/// short, is its task's objective.
#[must_use]
pub fn undeclined_task<'t>(
    task: &'t Task,
    all: &[oath_core::event::EventEnvelope],
) -> std::borrow::Cow<'t, Task> {
    let (_, began) = declined_in(all);
    let objective = task.objective.trim();
    let declined = !objective.is_empty()
        && all
            .iter()
            .filter(|event| began.contains(&event.id))
            .any(|event| {
                event.payload.said_by_the_person().is_some_and(|message| {
                    let (ContentRef::Inline { text, .. }
                    | ContentRef::Artifact {
                        digest_text: text, ..
                    }) = &message.content;
                    text.trim().starts_with(objective)
                })
            });
    if declined {
        std::borrow::Cow::Owned(Task {
            objective: "(left out: a model declined the request it came from; the person's latest \
                        message says what they want)"
                .to_owned(),
            ..task.clone()
        })
    } else {
        std::borrow::Cow::Borrowed(task)
    }
}

/// The recent conversational tail (P4).
///
/// One fragment rather than one per message, with a gist rendering the compiler
/// can fall back to: the tail is the first thing budget pressure should
/// compress, and compressing it as a unit keeps the conversation coherent rather
/// than leaving an arbitrary half of it.
#[must_use]
pub fn transcript_fragment(entries: &[TranscriptEntry]) -> Option<FragmentSource> {
    if entries.is_empty() {
        return None;
    }
    let full: String = entries
        .iter()
        .map(|entry| format!("{}: {}\n", entry.speaker, entry.text))
        .collect();
    let gist = format!(
        "{} earlier message(s) in this session; ask if you need them",
        entries.len()
    );

    Some(
        FragmentSource::full(
            FragmentKind::Transcript,
            SemanticRole::Transcript,
            ContextAuthority::ExternalEvidence,
            ContextPriority::RecentTail,
            "session:transcript",
            full,
        )
        .with_rendering(Fidelity::Gist, gist),
    )
}

/// The event types the transcript projection is built from.
///
/// Named here so a reader can see that the projection covers exactly the
/// catalogue's message events and nothing is quietly missing.
#[must_use]
pub fn transcript_event_types() -> Vec<EventType> {
    [
        "session.user_message.received",
        "turn.message.received",
        "turn.message.heard",
        "turn.message.withdrawn",
        "session.assistant_message.completed",
    ]
    .into_iter()
    .map(|name| EventType::new(name).expect("catalogue names are valid"))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::ids::{ArtifactId, TaskId};
    use oath_core::time::Timestamp;

    fn task() -> Task {
        Task {
            forked_from_task_id: None,
            continues_task_id: None,
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
            id: TaskId::generate(),
            session_id: SessionId::generate(),
            parent_task_id: None,
            assigned_agent_id: None,
            objective: "make add() add".into(),
            deliverable: Some("a passing test".into()),
            success_criteria: vec!["cargo test exits 0".into()],
            initial_constraints: vec!["do not touch generated files".into()],
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: Timestamp::UNIX_EPOCH,
            amended_at: None,
        }
    }

    #[test]
    fn runtime_constraints_are_rendered_at_task_state_priority_and_only_when_present() {
        // The active runtime constraints are rendered into compiled context and
        // survive compaction. P2 is where the compiler keeps what it must not
        // drop, and a separate fragment keeps them apart from the contract,
        // which was agreed rather than discovered.
        use oath_core::authority::EvidenceAuthority;
        use oath_core::task::{TaskConstraintKind, TaskConstraintStatus};
        assert!(constraints_fragment(&[]).is_none());
        let t = task();
        let constraint = TaskConstraint {
            id: oath_core::ids::TaskConstraintId::generate(),
            task_id: t.id,
            kind: TaskConstraintKind::Prohibition,
            content: "do not touch production".into(),
            source_event_id: oath_core::ids::EventId::generate(),
            authority: EvidenceAuthority::ToolDirectObservation,
            status: TaskConstraintStatus::Active,
            created_at: Timestamp::UNIX_EPOCH,
            expires_at: None,
        };
        let fragment = constraints_fragment(std::slice::from_ref(&constraint)).expect("rendered");
        assert_eq!(fragment.kind, FragmentKind::TaskConstraint);
        assert_eq!(fragment.priority, ContextPriority::Anchors);
        assert_ne!(fragment.source_ref, contract_fragment(&t).source_ref);
        assert!(
            fragment
                .renderings
                .iter()
                .any(|r| r.text.contains("do not touch production"))
        );
    }

    // The person's terms and refusals are compiled in their own fragment at
    // `USER_CONSTRAINT` and nowhere else; the contract keeps the terms the
    // person did not set and the recorded-constraint fragment a policy's
    // refusals, both at `ACTIVE_TASK_STATE`; and a term written before terms
    // recorded their origin, with no origin, stays in the contract.
    #[test]
    fn the_persons_constraints_leave_the_contract_and_the_rest_stay_at_task_state() {
        use oath_core::authority::EvidenceAuthority;
        use oath_core::task::{
            ConstraintOrigin, ContractConstraint, TaskConstraintKind, TaskConstraintStatus,
        };
        let mut t = task();
        t.initial_constraints = vec![
            ContractConstraint::new("PERSON-TERM", ConstraintOrigin::Person),
            ContractConstraint::new("PERSON-CARRIED", ConstraintOrigin::PersonRefusal),
            ContractConstraint::new("POLICY-CARRIED", ConstraintOrigin::PolicyRefusal),
            ContractConstraint::unattributed("OLDER-TERM"),
        ];
        let recorded = |authority, content: &str| TaskConstraint {
            id: oath_core::ids::TaskConstraintId::generate(),
            task_id: t.id,
            kind: TaskConstraintKind::Prohibition,
            content: content.into(),
            source_event_id: oath_core::ids::EventId::generate(),
            authority,
            status: TaskConstraintStatus::Active,
            created_at: Timestamp::UNIX_EPOCH,
            expires_at: None,
        };
        let active = [
            recorded(EvidenceAuthority::UserExplicit, "PERSON-REFUSED"),
            recorded(EvidenceAuthority::ToolDirectObservation, "POLICY-REFUSED"),
        ];
        let text = |f: &FragmentSource| f.renderings[0].text.clone();

        let persons = user_constraints_fragment(&t, &active).expect("the person set some");
        assert_eq!(persons.context_authority, ContextAuthority::UserConstraint);
        assert_eq!(persons.semantic_role, SemanticRole::UserConstraint);
        assert_eq!(
            persons.source_ref,
            format!("task:{}/user_constraints", t.id)
        );
        let contract = contract_fragment(&t);
        assert_eq!(
            contract.context_authority,
            ContextAuthority::ActiveTaskState
        );
        let others = constraints_fragment(&active).expect("a policy's refusal");
        assert_eq!(others.context_authority, ContextAuthority::ActiveTaskState);
        for (words, home) in [
            ("PERSON-TERM", &persons),
            ("PERSON-CARRIED", &persons),
            ("PERSON-REFUSED", &persons),
            ("POLICY-CARRIED", &contract),
            ("OLDER-TERM", &contract),
            ("POLICY-REFUSED", &others),
        ] {
            for fragment in [&persons, &contract, &others] {
                assert_eq!(
                    text(fragment).contains(words),
                    std::ptr::eq(fragment, home),
                    "{words} in {}: {}",
                    fragment.source_ref,
                    text(fragment)
                );
            }
        }
        // None when the person set nothing, and the policy's alone have no
        // fragment of the person's.
        assert!(user_constraints_fragment(&task(), &active[1..]).is_none());
        assert!(constraints_fragment(&active[..1]).is_none());
    }

    #[test]
    fn the_contract_and_the_state_are_separate_fragments() {
        // They are separate inputs and stay separate. One fragment carrying
        // both would make "did the agent move the goalposts?" unanswerable from
        // the compiled context.
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let contract = contract_fragment(&task);
        let progress = state_fragment(&state);

        assert_ne!(contract.source_ref, progress.source_ref);
        assert!(contract.source_ref.ends_with("/contract"));
        assert!(progress.source_ref.ends_with("/state"));

        let contract_text = &contract.renderings[0].text;
        assert!(contract_text.contains("make add() add"));
        assert!(contract_text.contains("cargo test exits 0"));
        let state_text = &progress.renderings[0].text;
        assert!(
            !state_text.contains("make add() add"),
            "execution state does not restate the contract"
        );
    }

    #[test]
    fn the_state_fragment_tells_the_model_which_version_to_quote() {
        // 20 needs `expected_task_state_version` on every proposal, and a model
        // can only supply one it was shown.
        let mut state = TaskState::initial(TaskId::generate(), Timestamp::UNIX_EPOCH);
        state.version = 7;
        let text = &state_fragment(&state).renderings[0].text;
        assert!(text.contains("task-state version: 7"));
        assert!(text.contains("expected_task_state_version"));
        assert!(
            text.contains(&state.task_id.to_string()),
            "and which task to name, or the proposal cannot be addressed"
        );
    }

    #[test]
    fn policy_outranks_everything_and_a_tool_result_outranks_nothing() {
        // As an ordering rather than as prose.
        let policy = policy_fragment("never exfiltrate credentials");
        let observation = observation_fragment("operation:1", "the test failed");
        assert!(policy.context_authority.is_directive());
        assert!(!observation.context_authority.is_directive());
        assert!(policy.context_authority > observation.context_authority);
        assert_eq!(
            observation.evidence_authority,
            Some(oath_core::authority::EvidenceAuthority::ToolDirectObservation),
            "a tool observation records where it came from"
        );
    }

    #[test]
    fn the_transcript_can_be_compressed_as_a_unit() {
        let entries = vec![
            TranscriptEntry {
                speaker: "user",
                text: "hello".into(),
            },
            TranscriptEntry {
                speaker: "assistant",
                text: "hello back".into(),
            },
        ];
        let fragment = transcript_fragment(&entries).unwrap();
        assert_eq!(fragment.renderings.len(), 2);
        assert_eq!(fragment.renderings[0].fidelity, Fidelity::Gist);
        assert!(fragment.renderings[1].text.contains("hello back"));
        assert!(transcript_fragment(&[]).is_none());
    }

    #[test]
    fn an_externalized_message_renders_its_digest_rather_than_its_artifact() {
        // What reaches context is the bounded observation. Fetching the blob to
        // render a transcript line would defeat externalizing it.
        let content = ContentRef::artifact(ArtifactId::generate(), "12000 characters").unwrap();
        assert_eq!(render_content(&content), "12000 characters");
    }

    #[test]
    fn a_message_in_the_transcript_names_what_its_editor_attached_and_never_its_contents() {
        // A later turn is told where an earlier message's attachments are, and
        // is not shown them again.
        let artifact_id = ArtifactId::generate();
        let message = oath_core::event::UserMessageReceived {
            files: Vec::new(),
            integration_prompt: None,
            integration_prompt_answer: None,
            content: ContentRef::inline("what does this do?").unwrap(),
            attachments: vec![oath_core::event::EditorAttachment {
                artifact_id,
                uri: "file:///srv/project/src/lib.rs".to_owned(),
                media_type: "text/x-rust".to_owned(),
            }],
        };
        let text = render_message(&message);
        assert!(text.starts_with("what does this do?\n"), "{text}");
        assert!(text.contains("file:///srv/project/src/lib.rs"), "{text}");
        assert!(text.contains(&artifact_id.to_string()), "{text}");

        let plain = oath_core::event::UserMessageReceived {
            files: Vec::new(),
            attachments: Vec::new(),
            ..message
        };
        assert_eq!(render_message(&plain), "what does this do?");
    }

    #[test]
    fn the_transcript_projection_covers_every_message_event() {
        let types: Vec<String> = transcript_event_types()
            .iter()
            .map(|t| t.as_str().to_owned())
            .collect();
        assert_eq!(
            types,
            vec![
                "session.user_message.received",
                "turn.message.received",
                "turn.message.heard",
                "turn.message.withdrawn",
                "session.assistant_message.completed"
            ]
        );
    }
}
