//! The `history.*` tools: paging a session's own past back in after
//! compaction.
//!
//! Events answer what actually happened; memory answers what the system
//! learned. A history tool reads the calling session's own history and no
//! other session's, a fork's being its lineage, its parent's events up to
//! the cut and then its own, from a closed set of families: `session.*`,
//! `turn.*`, `task.*`, `tool.*`, `operation.*` and `approval.*`. Memory's
//! events have the memory tools, and a context's making has `context.inspect`.
//! An event outside the session's history, a parent's after the cut included,
//! or one outside the families, is not found rather than refused, so its
//! existence is not disclosed.
//!
//! What was said is history: messages, a model's output and a tool call's
//! arguments are shown as the ledger holds them. A memory tool's result is not;
//! it is shown by the memories it named, never their words, so what a person
//! had forgotten is not paged back in.
//!
//! Each call is an operation, authorized by `history.read` through the broker
//! and checked again here. Searching scans the session's events in process,
//! which a session's size allows; an index waits for a session that needs one.

use std::collections::HashMap;
use std::sync::Arc;

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, EventId, OperationId, TaskId};
use oath_execution::capability::history::require_read;
use oath_execution::{Authorization, CapabilityError};
use oath_inference::contract::ToolDescriptor;
use oath_store::EventStore;
use serde::Deserialize;

/// The most events a search returns. **Provisional**.
pub const MAX_SEARCH_RESULTS: usize = 20;

/// The most events one read returns. **Provisional**.
pub const MAX_READ_EVENTS: usize = 50;

/// How long one event's line in a search or a read may be. **Provisional**:
/// long enough for an event's identity, time, type and the opening of what it
/// says, short enough that a page holds several.
pub const LINE_CHARS: usize = 240;

/// How much of an observation a page of events fills before it stops and
/// says where to continue, below the observation's own bound so the place to
/// continue from is never what the bound cuts off. **Provisional**: set under
/// the observation bound with room for the heading.
const PAGE_BYTES: usize = 1_800;

/// The families a history tool shows. Closed.
pub const FAMILIES: &[&str] = &[
    "session.",
    "turn.",
    "task.",
    "tool.",
    "operation.",
    "approval.",
];

/// A `history.*` call, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryToolRequest {
    /// `history.search`.
    Search(SearchRequest),
    /// `history.read`.
    Read(ReadRequest),
    /// `history.event`.
    Event(EventRequest),
}

/// `history.search(query, limit?, task?, agent?)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    /// The words to find.
    pub query: String,
    /// At most this many, and never more than [`MAX_SEARCH_RESULTS`].
    #[serde(default)]
    pub limit: Option<usize>,
    /// Only events of this task.
    #[serde(default, deserialize_with = "one_or_none")]
    pub task: Option<TaskId>,
    /// Only events of this agent.
    #[serde(default, deserialize_with = "one_or_none")]
    pub agent: Option<AgentId>,
}

/// An identity a caller may leave out, or give as an empty word, as a model does for what it has
/// nothing to say of.
fn one_or_none<'de, D, T>(reader: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    use serde::de::Error as _;
    match Option::<serde_json::Value>::deserialize(reader)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(word)) if word.trim().is_empty() => Ok(None),
        Some(given) => serde_json::from_value(given)
            .map(Some)
            .map_err(D::Error::custom),
    }
}

/// `history.read(from, to?, limit?)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    /// The first event to return.
    pub from: EventId,
    /// The last, when given.
    #[serde(default, deserialize_with = "one_or_none")]
    pub to: Option<EventId>,
    /// At most this many, and never more than [`MAX_READ_EVENTS`].
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `history.event(id)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRequest {
    /// The event.
    pub id: EventId,
}

impl HistoryToolRequest {
    /// Parse a call to `name`, if `name` is a history tool.
    #[must_use]
    pub fn parse(name: &str, arguments: &str) -> Option<Result<Self, CapabilityError>> {
        let invalid = |e: serde_json::Error| CapabilityError::InvalidArguments {
            detail: e.to_string(),
        };
        Some(match name {
            "history.search" => serde_json::from_str(arguments)
                .map(Self::Search)
                .map_err(invalid),
            "history.read" => serde_json::from_str(arguments)
                .map(Self::Read)
                .map_err(invalid),
            "history.event" => serde_json::from_str(arguments)
                .map(Self::Event)
                .map_err(invalid),
            _ => return None,
        })
    }
}

/// The three tools' descriptors.
#[must_use]
pub fn descriptors() -> Vec<ToolDescriptor> {
    let event_id =
        serde_json::json!({ "type": "string", "description": "An event id, `event_...`." });
    vec![
        ToolDescriptor {
            name: "history.search".into(),
            description: "Search this session's own history, what was said and what the tools \
                          did, including what has left the context, for events holding the words \
                          of a query. Newest first among equals."
                .into(),
            input_schema: serde_json::json!({
                "type": "object", "required": ["query"], "additionalProperties": false,
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_SEARCH_RESULTS },
                    "task": { "type": "string", "description": "Only this task's events." },
                    "agent": { "type": "string", "description": "Only this agent's events." }
                }
            }),
        },
        ToolDescriptor {
            name: "history.read".into(),
            description: "Read this session's events in order, from one event, up to another or \
                          a limit; the answer says where to continue."
                .into(),
            input_schema: serde_json::json!({
                "type": "object", "required": ["from"], "additionalProperties": false,
                "properties": {
                    "from": event_id,
                    "to": event_id,
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_READ_EVENTS }
                }
            }),
        },
        ToolDescriptor {
            name: "history.event".into(),
            description: "Read one event of this session in full, naming the artifacts that hold \
                          anything larger."
                .into(),
            input_schema: serde_json::json!({
                "type": "object", "required": ["id"], "additionalProperties": false,
                "properties": { "id": event_id }
            }),
        },
    ]
}

/// The ledger the history tools read.
#[derive(Debug, Clone)]
pub struct History {
    events: Arc<dyn EventStore>,
}

impl History {
    /// Reading `events`.
    #[must_use]
    pub fn new(events: Arc<dyn EventStore>) -> Self {
        Self { events }
    }

    /// Carry out a history tool under `authorization`, which must cover
    /// `history.read`: the observation the model reads and a structured value.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] when the authorization does
    /// not cover reading history, and [`CapabilityError::NotFound`] for an
    /// event not in the calling session's history.
    pub fn run_tool(
        &self,
        authorization: &Authorization,
        request: &HistoryToolRequest,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        require_read(authorization)?;
        let session = authorization.context().session_id;
        // The session's history: a fork's is its lineage, its parent's
        // events up to the cut and then its own, and never the parent's.
        let all = self.events.read_history(session, None, None)?;
        // Each agent reads only its own past: a child its own events, and the
        // root the events no child wrote, since what a child did reaches its
        // parent only as the result it returns.
        let all = crate::situation::own_events(&all, authorization.context().agent_id);
        let shown: Vec<&EventEnvelope> = all.iter().filter(|e| in_families(e)).collect();
        let tools = tool_names(&all);
        match request {
            HistoryToolRequest::Search(search) => Ok(self.search(&shown, &tools, search)),
            HistoryToolRequest::Read(read) => {
                let start = position(&shown, read.from)?;
                let end = match read.to {
                    Some(to) => position(&shown, to)?,
                    None => shown.len().saturating_sub(1),
                };
                if end < start {
                    return Err(CapabilityError::InvalidArguments {
                        detail: format!(
                            "{} comes before {}; read from the earlier event",
                            read.to.map(|to| to.to_string()).unwrap_or_default(),
                            read.from
                        ),
                    });
                }
                let limit = bounded(read.limit, MAX_READ_EVENTS);
                let range = &shown[start..=end];
                let taken = &range[..range.len().min(limit)];
                let (lines, values, cut) = page(taken, &tools);
                // Where to continue: the first event the page did not hold,
                // whether the page or the limit stopped it, and never past
                // the `to` the call named.
                let next = cut.map_or_else(|| range.get(taken.len()), |at| taken.get(at));
                let mut text = format!("{} event(s)", lines.len());
                if let Some(next) = next {
                    text.push_str(&format!("; continue with history.read from {}", next.id));
                    if let Some(to) = read.to {
                        text.push_str(&format!(" to {to}"));
                    }
                }
                Ok((
                    format!("{text}\n{}", lines.join("\n")),
                    serde_json::json!({ "events": values, "next": next.map(|e| e.id) }),
                ))
            }
            HistoryToolRequest::Event(EventRequest { id }) => {
                let event = shown[position(&shown, *id)?];
                let mut text = format!(
                    "{} {} {}{}\n{}",
                    event.id,
                    event.occurred_at.to_rfc3339(),
                    event.event_type.as_str(),
                    event
                        .turn_id
                        .map(|turn| format!(" in {turn}"))
                        .unwrap_or_default(),
                    body(event, &tools, usize::MAX)
                );
                // What it keeps for its person is not the agent's to be told of.
                let refs: Vec<_> = (event.artifact_refs.iter())
                    .filter(|r| r.is_for_agents())
                    .collect();
                if !refs.is_empty() {
                    let names: Vec<String> =
                        refs.iter().map(|r| r.artifact_id.to_string()).collect();
                    text.push_str(&format!(
                        "\nartifacts: {}; read them with artifact.read",
                        names.join(", ")
                    ));
                }
                // Its whole body, as the tool shows one event, and the
                // artifacts holding anything larger.
                let mut value = summary(event, body(event, &tools, usize::MAX));
                value["artifacts"] = refs
                    .iter()
                    .map(|r| serde_json::json!(r.artifact_id))
                    .collect();
                Ok((text, value))
            }
        }
    }

    fn search(
        &self,
        shown: &[&EventEnvelope],
        tools: &HashMap<OperationId, String>,
        search: &SearchRequest,
    ) -> (String, serde_json::Value) {
        let words: Vec<String> = search
            .query
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.chars().count() >= 2)
            .map(str::to_lowercase)
            .fold(Vec::new(), |mut all, word| {
                if !all.contains(&word) {
                    all.push(word);
                }
                all
            });
        let limit = bounded(search.limit, MAX_SEARCH_RESULTS);
        let mut scored: Vec<(usize, &EventEnvelope)> = shown
            .iter()
            .filter(|e| search.task.is_none_or(|task| e.task_id == Some(task)))
            .filter(|e| search.agent.is_none_or(|agent| e.agent_id == Some(agent)))
            .filter_map(|event| {
                let text = body(event, tools, usize::MAX).to_lowercase();
                let hits = words.iter().filter(|w| text.contains(w.as_str())).count();
                (hits > 0).then_some((hits, *event))
            })
            .collect();
        // Most words held first, then newest first among equals.
        scored.sort_by(|(a_hits, a), (b_hits, b)| {
            b_hits.cmp(a_hits).then(b.global_seq.cmp(&a.global_seq))
        });
        let found: Vec<&EventEnvelope> = scored.into_iter().take(limit).map(|(_, e)| e).collect();
        if found.is_empty() {
            return (
                "no event in this session's history holds those words".to_owned(),
                serde_json::json!({ "events": [], "more": 0 }),
            );
        }
        let (lines, values, cut) = page(&found, tools);
        let mut text = format!("{} matching event(s)", lines.len());
        // A search's results are ranked, not in the ledger's order, so a
        // page it could not hold is not continued with history.read: the
        // rest are found by asking for fewer, or for more exact words.
        let more = found.len() - lines.len();
        if cut.is_some() {
            text.push_str(&format!(
                "; {more} more did not fit, so ask with a lower limit or more exact words"
            ));
        }
        (
            format!("{text}\n{}", lines.join("\n")),
            serde_json::json!({ "events": values, "more": more }),
        )
    }
}

/// Lines for `events`, as many as fit a page, with where the page stopped
/// when they did not all fit, and each event's value: its identity and what
/// its line shows of it, never more.
fn page(
    events: &[&EventEnvelope],
    tools: &HashMap<OperationId, String>,
) -> (Vec<String>, Vec<serde_json::Value>, Option<usize>) {
    let mut lines = Vec::new();
    let mut values = Vec::new();
    let mut used = 0;
    for (index, event) in events.iter().enumerate() {
        let (line, shown) = line(event, tools);
        if used + line.len() > PAGE_BYTES && !lines.is_empty() {
            return (lines, values, Some(index));
        }
        used += line.len() + 1;
        lines.push(line);
        values.push(summary(event, shown));
    }
    (lines, values, None)
}

/// An event's line, and the part of it that is the event's body: what a
/// search or a read shows of what it says.
fn line(event: &EventEnvelope, tools: &HashMap<OperationId, String>) -> (String, String) {
    let head = format!(
        "{} {} {}{}: ",
        event.id,
        event.occurred_at.to_rfc3339(),
        event.event_type.as_str(),
        event
            .turn_id
            .map(|turn| format!(" ({turn})"))
            .unwrap_or_default(),
    );
    let text = format!("{head}{}", body(event, tools, LINE_CHARS));
    let line = clip(&text.replace('\n', " "), LINE_CHARS);
    let shown = line.strip_prefix(&head).unwrap_or_default().to_owned();
    (line, shown)
}

/// What an event says, bounded at `chars`.
fn body(event: &EventEnvelope, tools: &HashMap<OperationId, String>, chars: usize) -> String {
    let said = match &event.payload {
        DomainEvent::UserMessageReceived(message)
        | DomainEvent::TurnMessageReceived(oath_core::event::TurnMessageReceived {
            message, ..
        }) => format!("user: {}", text(&message.content)),
        DomainEvent::AssistantMessageCompleted(message) => {
            format!("assistant: {}", text(&message.content))
        }
        DomainEvent::ToolCallRequested(requested) => format!(
            "{} called {} with {}",
            requested.operation_id,
            requested.tool_name,
            text(&requested.arguments)
        ),
        DomainEvent::OperationCompleted(completed) => {
            let tool = tools
                .get(&completed.operation_id)
                .cloned()
                .unwrap_or_default();
            let observed = text(&completed.observation);
            if tool.starts_with("memory.") {
                // A memory tool's result by the memories it named.
                crate::observation::Observation {
                    tool,
                    operation_id: completed.operation_id,
                    text: observed,
                    artifacts: Vec::new(),
                    shown: Vec::new(),
                    sources: Vec::new(),
                    failed: false,
                    evidence: None,
                    image: None,
                    carried: false,
                    notes: Vec::new(),
                    asked: None,
                    after: None,
                }
                .by_identity()
            } else {
                format!("{} ({tool}) completed: {observed}", completed.operation_id)
            }
        }
        DomainEvent::OperationFailed(_)
        | DomainEvent::OperationCancelled(_)
        | DomainEvent::OperationUnknown(_) => {
            let (operation_id, status, error) = event
                .payload
                .operation_ending()
                .expect("an operation's ending names it");
            format!(
                "{operation_id} ended {}: {error}",
                serde_json::to_value(status)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
            )
        }
        DomainEvent::TaskStateUpdated(updated) => format!(
            "task {} now {} (version {}), changed {}",
            updated.task_id,
            word(&updated.status),
            updated.version,
            updated
                .changed
                .iter()
                .map(word)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        DomainEvent::TurnCompleted(completed) => format!(
            "turn ended {}, {}",
            word(&completed.status),
            word(&completed.outcome)
        ),
        DomainEvent::ApprovalRequested(requested) => {
            format!("approval {} requested", requested.approval_id)
        }
        _ => String::new(),
    };
    clip(&said, chars)
}

/// An event's value: identity, type, when, its turn, task and agent, and
/// `text`, what the tool showed it saying.
fn summary(event: &EventEnvelope, text: String) -> serde_json::Value {
    serde_json::json!({
        "id": event.id,
        "type": event.event_type.as_str(),
        "occurred_at": event.occurred_at.to_rfc3339(),
        "turn_id": event.turn_id,
        "task_id": event.task_id,
        "agent_id": event.agent_id,
        "text": text,
    })
}

fn in_families(event: &EventEnvelope) -> bool {
    let name = event.event_type.as_str();
    FAMILIES.iter().any(|family| name.starts_with(family))
}

fn tool_names(events: &[EventEnvelope]) -> HashMap<OperationId, String> {
    events
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::ToolCallRequested(requested) => {
                Some((requested.operation_id, requested.tool_name.clone()))
            }
            _ => None,
        })
        .collect()
}

/// Where `id` is among the shown events: not found when it is not one of
/// this session's, or not in the families shown.
fn position(shown: &[&EventEnvelope], id: EventId) -> Result<usize, CapabilityError> {
    shown
        .iter()
        .position(|event| event.id == id)
        .ok_or_else(|| CapabilityError::NotFound {
            detail: format!("no event {id} in this session's history"),
        })
}

fn text(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact {
            artifact_id,
            digest_text,
            ..
        } => format!("{digest_text} (whole in {artifact_id})"),
    }
}

fn word<T: serde::Serialize + std::fmt::Debug>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{value:?}"))
}

/// A call's limit, or `max` when it names none, never below one or above
/// `max`.
fn bounded(limit: Option<usize>, max: usize) -> usize {
    limit.unwrap_or(max).clamp(1, max)
}

fn clip(text: &str, chars: usize) -> String {
    if text.chars().count() <= chars {
        text.to_owned()
    } else {
        format!("{}…", text.chars().take(chars).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A search returns at most twenty and a read at most fifty, whatever a call
    // asks for, and at least one.
    #[test]
    fn a_limit_is_held_within_its_cap() {
        assert_eq!(bounded(Some(500), MAX_SEARCH_RESULTS), 20);
        assert_eq!(bounded(Some(500), MAX_READ_EVENTS), 50);
        assert_eq!(bounded(None, MAX_READ_EVENTS), 50);
        assert_eq!(bounded(Some(0), MAX_READ_EVENTS), 1);
        assert_eq!(bounded(Some(7), MAX_SEARCH_RESULTS), 7);
    }

    // What a model leaves out it may also give as an empty word; what is no identity is refused.
    #[test]
    fn an_identity_left_out_or_given_empty_is_none() {
        let asked = |more: &str| {
            serde_json::from_str::<SearchRequest>(&format!("{{\"query\": \"cargo\"{more}}}"))
        };
        for more in ["", ", \"task\": null", ", \"task\": \"\", \"agent\": \" \""] {
            let asked = asked(more).unwrap();
            assert_eq!((asked.task, asked.agent), (None, None), "{more}");
        }
        let task = TaskId::generate();
        let given = asked(&format!(", \"task\": \"{task}\"")).unwrap();
        assert_eq!(given.task, Some(task));
        assert!(asked(", \"agent\": \"agent_\"").is_err());
    }
}
