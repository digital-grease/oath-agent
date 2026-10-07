//! The `history.*` tools: paging a session's own past back in after
//! compaction.
//!
//! Events answer what actually happened; memory answers what the system
//! learned. A history tool reads the calling session's own events and no
//! other's, from a closed set of families: `session.*`, `turn.*`, `task.*`,
//! `tool.*`, `operation.*` and `approval.*`. Memory's events have the memory
//! tools, and a context's making has `context.inspect`. Another session's
//! event, or one outside the families, is not found rather than refused, so its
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
use oath_store::{EventQuery, EventStore};
use serde::Deserialize;

/// The most events a search returns. **Provisional**.
pub const MAX_SEARCH_RESULTS: usize = 20;

/// The most events one read returns. **Provisional**.
pub const MAX_READ_EVENTS: usize = 50;

/// How long one event's line in a search or a read may be.
pub const LINE_CHARS: usize = 240;

/// How much of an observation a page of events fills before it stops and
/// says where to continue, below the observation's own bound so the place to
/// continue from is never what the bound cuts off.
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
    #[serde(default)]
    pub task: Option<TaskId>,
    /// Only events of this agent.
    #[serde(default)]
    pub agent: Option<AgentId>,
}

/// `history.read(from, to?, limit?)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    /// The first event to return.
    pub from: EventId,
    /// The last, when given.
    #[serde(default)]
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
        let all = self.events.read(&EventQuery::for_session(session))?;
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
                let limit = read
                    .limit
                    .unwrap_or(MAX_READ_EVENTS)
                    .clamp(1, MAX_READ_EVENTS);
                let range: Vec<&EventEnvelope> = shown[start..=end.max(start)]
                    .iter()
                    .take(limit)
                    .copied()
                    .collect();
                Ok(page(
                    &range,
                    &tools,
                    "event(s)",
                    shown.get(start + limit).copied(),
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
                if !event.artifact_refs.is_empty() {
                    let names: Vec<String> = event
                        .artifact_refs
                        .iter()
                        .map(|r| r.artifact_id.to_string())
                        .collect();
                    text.push_str(&format!(
                        "\nartifacts: {}; read them with artifact.read",
                        names.join(", ")
                    ));
                }
                Ok((text, summary(event)))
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
        let limit = search
            .limit
            .unwrap_or(MAX_SEARCH_RESULTS)
            .clamp(1, MAX_SEARCH_RESULTS);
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
                serde_json::Value::Array(Vec::new()),
            );
        }
        page(&found, tools, "matching event(s)", None)
    }
}

/// Lines for `events`, as many as fit a page, saying where to continue when
/// they do not all fit or `next` follows.
fn page(
    events: &[&EventEnvelope],
    tools: &HashMap<OperationId, String>,
    what: &str,
    next: Option<&EventEnvelope>,
) -> (String, serde_json::Value) {
    let mut lines = Vec::new();
    let mut values = Vec::new();
    let mut used = 0;
    let mut cut = None;
    for (index, event) in events.iter().enumerate() {
        let line = line(event, tools);
        if used + line.len() > PAGE_BYTES && !lines.is_empty() {
            cut = Some(event.id);
            let _ = index;
            break;
        }
        used += line.len() + 1;
        lines.push(line);
        values.push(summary(event));
    }
    let continue_from = cut.or_else(|| next.map(|e| e.id));
    let mut text = format!("{} {what}", lines.len());
    if let Some(from) = continue_from {
        text.push_str(&format!("; continue with history.read from {from}"));
    }
    text.push('\n');
    text.push_str(&lines.join("\n"));
    (text, serde_json::Value::Array(values))
}

fn line(event: &EventEnvelope, tools: &HashMap<OperationId, String>) -> String {
    let text = format!(
        "{} {}{}: {}",
        event.id,
        event.event_type.as_str(),
        event
            .turn_id
            .map(|turn| format!(" ({turn})"))
            .unwrap_or_default(),
        body(event, tools, LINE_CHARS)
    );
    clip(&text.replace('\n', " "), LINE_CHARS)
}

/// What an event says, bounded at `chars`.
fn body(event: &EventEnvelope, tools: &HashMap<OperationId, String>, chars: usize) -> String {
    let said = match &event.payload {
        DomainEvent::UserMessageReceived(message) => format!("user: {}", text(&message.content)),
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
                    sources: Vec::new(),
                    failed: false,
                }
                .by_identity()
            } else {
                format!("{} ({tool}) completed: {observed}", completed.operation_id)
            }
        }
        DomainEvent::OperationFailed(failed) => format!(
            "{} failed, {}: {}",
            failed.operation_id,
            serde_json::to_value(failed.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            failed.error
        ),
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

fn summary(event: &EventEnvelope) -> serde_json::Value {
    serde_json::json!({
        "id": event.id,
        "type": event.event_type.as_str(),
        "turn_id": event.turn_id,
        "occurred_at": event.occurred_at.to_rfc3339(),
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

fn clip(text: &str, chars: usize) -> String {
    if text.chars().count() <= chars {
        text.to_owned()
    } else {
        format!("{}…", text.chars().take(chars).collect::<String>())
    }
}
