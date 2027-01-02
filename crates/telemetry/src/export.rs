//! The trace projection a telemetry exporter is given.
//!
//! One [`ExportRecord`] for every ledger event, in committed order, so a
//! batch names every position it covers and none is dropped silently. A
//! record carries the event's identities, type, stream and times, and its
//! causation, which is `METADATA`; an event that opens or closes a span says
//! so, with the span's kind, identity, parent and status, so an exporter can
//! build hierarchy without keeping state of its own; and its counts, token
//! usage, budgets and an exit code, are measures.
//!
//! What `SAFE` adds is a short list of named fields per event, each chosen
//! here, every credential the secret gate's patterns know in it replaced
//! (`oath_core::secret::redact`), and cut to [`MAX_ATTRIBUTE_CHARS`]: a tool's
//! name, an operation's kind and failure text, a route's deployment, a denial's
//! reason, a program's path. Never a body: no message, no argument, no
//! observation, no memory, no artifact. The bundle projection shows no body at
//! `SAFE` either, and no event is yet classified above `NORMAL` when it is
//! written, so a classification alone would not keep one. An event classified
//! above what the visibility may emit ([`crate::TraceVisibility::may_emit`])
//! carries no attribute at all.
//!
//! Pure: what the store knows that an event does not, when a span began and
//! whether an agent is a child, is asked of a [`SpanLookup`] the host
//! provides.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{
    AgentId, CorrelationId, EventId, PrincipalId, SessionId, TaskId, TurnId, WorkspaceId,
};
use oath_core::plugin::ExportVisibility;
use oath_core::time::Timestamp;

use crate::TraceVisibility;

/// The version of this projection's shape. A plugin is told it with every
/// batch; a change that removes or renames a field is a new version.
pub const EXPORT_FORMAT_VERSION: u32 = 1;

/// The longest attribute value given. **Provisional**: a tool's name, a
/// path or a failure's first sentence fits; a quoted file does not.
pub const MAX_ATTRIBUTE_CHARS: usize = 256;

/// One batch for an exporter: the records after one ledger position,
/// through another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportBatch {
    /// [`EXPORT_FORMAT_VERSION`].
    pub format_version: u32,
    /// What the exporter may see.
    pub visibility: ExportVisibility,
    /// The position the batch starts after.
    pub after_global_seq: u64,
    /// The last position it covers.
    pub through_global_seq: u64,
    /// One record for each event in between, in committed order.
    pub records: Vec<ExportRecord>,
}

/// One event, projected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRecord {
    /// Its committed position.
    pub global_seq: u64,
    /// Its identity.
    pub event_id: EventId,
    /// Its type.
    pub event_type: String,
    /// Its stream, as `kind:id`.
    pub stream: String,
    /// When it happened.
    pub occurred_at: Timestamp,
    /// When it was recorded.
    pub recorded_at: Timestamp,
    /// The trace it belongs to: its session, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Whose authority it was recorded under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<PrincipalId>,
    /// Its session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Its task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// Its agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
    /// Its turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    /// Its workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    /// The event that caused it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causation_id: Option<EventId>,
    /// The work it was part of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<CorrelationId>,
    /// The span it opens, closes or is, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<SpanMark>,
    /// Its counts.
    #[serde(default, skip_serializing_if = "Measures::is_empty")]
    pub measures: Measures,
    /// Its named fields at this visibility, each cut to
    /// [`MAX_ATTRIBUTE_CHARS`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

/// A span's kind. Closed: a kind joins with the events that bound it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpanKind {
    /// `session.created` to `session.closed`; a trace's root.
    Session,
    /// A child agent: `agent.started` to `agent.ended`.
    Agent,
    /// `turn.started` to `turn.completed`.
    Turn,
    /// `context.compiled`, an instant: its start names a demand and its end
    /// a manifest, so the two are not paired.
    ContextCompile,
    /// `inference.invocation.started` to `inference.invocation.completed`.
    Inference,
    /// A tool's or Python's operation: `operation.started` to its ending.
    Operation,
    /// A change set's publish: `changeset.publish.started` to its ending.
    Publish,
    /// A sandboxed process: `process.started` to `process.ended`.
    Process,
}

/// Where in its span an event is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpanPhase {
    /// It opens the span.
    Start,
    /// It closes the span.
    End,
    /// It is the whole span.
    Instant,
}

/// The span an event opens, closes or is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanMark {
    /// Its kind.
    pub kind: SpanKind,
    /// Its identity: the record's own, as the ledger names it.
    pub span_id: String,
    /// The span it is within, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// Where this event is in it.
    pub phase: SpanPhase,
    /// How it ended, a closed vocabulary's value, at its end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// When it began, at its end, so an exporter keeps no state across
    /// batches or restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
}

/// An event's counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Measures {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_fragments: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_candidates: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_budget: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_reserve: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicts: Option<u64>,
    /// The reasoning items a call carried of its turn's earlier answers,
    /// where it carried any: counts, never the reasoning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_items_carried: Option<u64>,
    /// How many of those its provider set aside, beside the count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_items_withheld: Option<u64>,
}

impl Measures {
    /// Whether it counts nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What the store knows that an event does not.
pub trait SpanLookup {
    /// When the span of `kind` named `span_id` began.
    fn started_at(&self, kind: SpanKind, span_id: &str) -> Option<Timestamp>;
    /// Whether `agent` is a child, whose span its turns are within; a root
    /// agent's turns are within its session's.
    fn is_child_agent(&self, agent: AgentId) -> bool;
}

/// A lookup that knows nothing: every end has no start time and every agent
/// is a root.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLookup;

impl SpanLookup for NoLookup {
    fn started_at(&self, _: SpanKind, _: &str) -> Option<Timestamp> {
        None
    }
    fn is_child_agent(&self, _: AgentId) -> bool {
        false
    }
}

/// `envelope` as an exporter at `visibility` may see it.
#[must_use]
pub fn project_event(
    envelope: &EventEnvelope,
    visibility: ExportVisibility,
    lookup: &dyn SpanLookup,
) -> ExportRecord {
    let span = span_of(envelope, lookup);
    let measures = measures_of(&envelope.payload);
    let level = match visibility {
        ExportVisibility::Metadata => TraceVisibility::Metadata,
        ExportVisibility::Safe => TraceVisibility::Safe,
    };
    // Each value carries no credential the secret gate's patterns know,
    // redacted before it is cut so no part of one is left past the cut.
    let attributes = if level.may_emit(envelope.sensitivity) {
        attributes_of(&envelope.payload)
            .into_iter()
            .map(|(name, value)| (name.to_owned(), cut(&oath_core::secret::redact(&value))))
            .collect()
    } else {
        BTreeMap::new()
    };
    ExportRecord {
        global_seq: envelope.global_seq.get(),
        event_id: envelope.id,
        event_type: envelope.event_type.to_string(),
        stream: envelope.stream.to_string(),
        occurred_at: envelope.occurred_at,
        recorded_at: envelope.recorded_at,
        trace_id: envelope.session_id.map(|s| s.to_string()),
        principal_id: envelope.principal_id,
        session_id: envelope.session_id,
        task_id: envelope.task_id,
        agent_id: envelope.agent_id,
        turn_id: envelope.turn_id,
        workspace_id: envelope.workspace_id,
        causation_id: envelope.causation_id,
        correlation_id: envelope.correlation_id,
        span,
        measures,
        attributes,
    }
}

/// A batch of `events`, all after `after_global_seq`, in committed order.
#[must_use]
pub fn project_batch(
    events: &[EventEnvelope],
    after_global_seq: u64,
    visibility: ExportVisibility,
    lookup: &dyn SpanLookup,
) -> ExportBatch {
    ExportBatch {
        format_version: EXPORT_FORMAT_VERSION,
        visibility,
        after_global_seq,
        through_global_seq: events
            .last()
            .map_or(after_global_seq, |e| e.global_seq.get()),
        records: events
            .iter()
            .map(|e| project_event(e, visibility, lookup))
            .collect(),
    }
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_ATTRIBUTE_CHARS).collect()
}

/// A closed vocabulary's value as it is written: an enum's variant name.
fn word<T: Serialize>(value: &T) -> Option<String> {
    match serde_json::to_value(value).ok()? {
        serde_json::Value::String(text) => Some(text),
        // A variant with data: its name, never the data.
        serde_json::Value::Object(map) if map.len() == 1 => map.keys().next().cloned(),
        _ => None,
    }
}

fn span_of(envelope: &EventEnvelope, lookup: &dyn SpanLookup) -> Option<SpanMark> {
    let turn = || envelope.turn_id.map(|t| t.to_string());
    let session = || envelope.session_id.map(|s| s.to_string());
    let within_turn = || turn().or_else(session);
    let start = |kind, id: String, parent: Option<String>| SpanMark {
        kind,
        span_id: id,
        parent_span_id: parent,
        phase: SpanPhase::Start,
        status: None,
        started_at: None,
    };
    let end = |kind, id: String, parent: Option<String>, status: Option<String>| SpanMark {
        kind,
        started_at: lookup.started_at(kind, &id),
        span_id: id,
        parent_span_id: parent,
        phase: SpanPhase::End,
        status,
    };
    let turn_parent = || match envelope.agent_id {
        Some(agent) if lookup.is_child_agent(agent) => Some(agent.to_string()),
        _ => session(),
    };
    Some(match &envelope.payload {
        DomainEvent::SessionCreated(e) => start(SpanKind::Session, e.session_id.to_string(), None),
        DomainEvent::SessionClosed(e) => {
            end(SpanKind::Session, e.session_id.to_string(), None, None)
        }
        // An archive ends a session's span unless a close already did: a
        // session archived from `COMPLETED` was closed. An unarchive opens none
        // again; what follows it is still in the session's trace.
        DomainEvent::SessionArchived(e)
            if e.archived_from != oath_core::session::SessionStatus::Completed =>
        {
            end(
                SpanKind::Session,
                e.session_id.to_string(),
                None,
                Some("ARCHIVED".into()),
            )
        }
        DomainEvent::AgentStarted(e) => start(
            SpanKind::Agent,
            e.agent_id.to_string(),
            Some(e.turn_id.to_string()),
        ),
        DomainEvent::AgentEnded(e) => end(
            SpanKind::Agent,
            e.agent_id.to_string(),
            None,
            word(&e.status),
        ),
        DomainEvent::TurnStarted(e) => start(SpanKind::Turn, e.turn_id.to_string(), turn_parent()),
        DomainEvent::TurnCompleted(e) => end(
            SpanKind::Turn,
            e.turn_id.to_string(),
            turn_parent(),
            word(&e.status),
        ),
        DomainEvent::ContextCompiled(e) => SpanMark {
            kind: SpanKind::ContextCompile,
            span_id: e.context_manifest_id.to_string(),
            parent_span_id: within_turn(),
            phase: SpanPhase::Instant,
            status: None,
            started_at: None,
        },
        DomainEvent::InferenceInvocationStarted(e) => start(
            SpanKind::Inference,
            e.invocation_id.to_string(),
            within_turn(),
        ),
        DomainEvent::InferenceInvocationCompleted(e) => end(
            SpanKind::Inference,
            e.invocation_id.to_string(),
            within_turn(),
            word(&e.finish_reason),
        ),
        DomainEvent::OperationStarted(e) => start(
            SpanKind::Operation,
            e.operation_id.to_string(),
            within_turn(),
        ),
        DomainEvent::OperationCompleted(e) => end(
            SpanKind::Operation,
            e.operation_id.to_string(),
            within_turn(),
            Some("COMPLETED".into()),
        ),
        DomainEvent::OperationFailed(e) => end(
            SpanKind::Operation,
            e.operation_id.to_string(),
            within_turn(),
            word(&e.status),
        ),
        DomainEvent::OperationCancelled(e) => end(
            SpanKind::Operation,
            e.operation_id.to_string(),
            within_turn(),
            Some("CANCELLED".into()),
        ),
        DomainEvent::OperationUnknown(e) => end(
            SpanKind::Operation,
            e.operation_id.to_string(),
            within_turn(),
            Some("UNKNOWN".into()),
        ),
        DomainEvent::ChangeSetPublishStarted(e) => start(
            SpanKind::Publish,
            e.changeset_id.to_string(),
            Some(e.operation_id.to_string()),
        ),
        DomainEvent::ChangeSetPublished(e) => end(
            SpanKind::Publish,
            e.changeset_id.to_string(),
            None,
            Some("PUBLISHED".into()),
        ),
        DomainEvent::ChangeSetConflicted(e) => end(
            SpanKind::Publish,
            e.changeset_id.to_string(),
            None,
            Some("CONFLICTED".into()),
        ),
        DomainEvent::ChangeSetRejected(e) => end(
            SpanKind::Publish,
            e.changeset_id.to_string(),
            None,
            Some("REJECTED".into()),
        ),
        DomainEvent::ProcessStarted(e) => start(
            SpanKind::Process,
            e.process_id.to_string(),
            e.operation_id.map(|o| o.to_string()).or_else(turn),
        ),
        DomainEvent::ProcessEnded(e) => end(
            SpanKind::Process,
            e.process_id.to_string(),
            None,
            word(&e.status),
        ),
        _ => return None,
    })
}

fn measures_of(payload: &DomainEvent) -> Measures {
    let mut m = Measures::default();
    match payload {
        DomainEvent::InferenceInvocationStarted(e) => {
            m.attempt_index = Some(u64::from(e.attempt_index));
        }
        DomainEvent::InferenceInvocationCompleted(e) => {
            m.input_tokens = Some(e.usage.input_tokens);
            m.output_tokens = Some(e.usage.output_tokens);
            m.reasoning_tokens = e.usage.reasoning_tokens;
            m.thinking_tokens = e.usage.thinking_tokens;
            m.cached_input_tokens = e.usage.cached_input_tokens;
            m.cache_write_tokens = e.usage.cache_write_tokens;
            m.cost_micros = e.usage.cost_micros;
            m.reasoning_items_carried = e.reasoning_carried.map(|c| u64::from(c.items()));
            m.reasoning_items_withheld = e.reasoning_carried.map(|c| u64::from(c.withheld()));
        }
        DomainEvent::ContextCompiled(e) => {
            m.selected_fragments = Some(u64::from(e.selected_fragment_count));
            m.excluded_candidates = Some(u64::from(e.excluded_candidate_count));
            m.input_budget = Some(e.input_budget);
            m.output_reserve = Some(e.output_reserve);
        }
        DomainEvent::ProcessEnded(e) => m.exit_code = e.exit_code.map(i64::from),
        DomainEvent::ChangeSetConflicted(e) => m.conflicts = Some(u64::from(e.conflicts)),
        _ => {}
    }
    m
}

/// The named fields `SAFE` adds, and those `METADATA` has too, by event.
/// An event not listed has none. Never a body (module docs).
fn attributes_of(payload: &DomainEvent) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    let mut put = |name, value: Option<String>| {
        if let Some(value) = value {
            out.push((name, value));
        }
    };
    match payload {
        DomainEvent::ToolCallRequested(e) => put("tool_name", Some(e.tool_name.clone())),
        DomainEvent::OperationStarted(e) => {
            put("operation_kind", Some(e.kind.clone()));
            put("recovery_strategy", word(&e.recovery_strategy));
        }
        DomainEvent::OperationFailed(e) => put("error", Some(e.error.clone())),
        DomainEvent::OperationCancelled(e) => put("reason", Some(e.reason.clone())),
        DomainEvent::OperationUnknown(e) => put("reason", Some(e.reason.clone())),
        DomainEvent::RouteSelected(e) => {
            put("model_id", Some(e.selected_model_id.to_string()));
            put("deployment_id", Some(e.selected_deployment_id.to_string()));
            put("reasoning_effort", word(&e.reasoning_effort));
        }
        DomainEvent::InferenceInvocationStarted(e) => {
            put("retry_reason", e.retry_reason.as_ref().and_then(word));
        }
        DomainEvent::InferenceInvocationCompleted(e) => {
            put(
                "structured_output",
                e.structured_output_mechanism.as_ref().and_then(word),
            );
        }
        DomainEvent::TurnCompleted(e) => put("outcome", word(&e.outcome)),
        DomainEvent::CapabilityDenied(e) => {
            put("capability", Some(e.capability.to_string()));
            put("denial", word(&e.reason));
        }
        DomainEvent::ApprovalRequested(e) => {
            put("capability", Some(e.capability.to_string()));
            put("risk", word(&e.risk));
        }
        DomainEvent::ProcessStarted(e) => {
            put("program", Some(e.command.program.clone()));
            put("lifecycle", word(&e.lifecycle_class));
        }
        DomainEvent::ExtensionPluginHealthChanged(e) => {
            put("status", word(&e.status));
            put("reason", Some(e.reason.clone()));
        }
        DomainEvent::ExtensionPluginStopped(e) => put("reason", Some(e.reason.clone())),
        // Why a kernel ended, `REQUESTED` among the reasons, and what kinds of
        // thing an execution displayed; never the display's text or its bytes,
        // which are a body.
        DomainEvent::KernelEnded(e) => put("reason", word(&e.reason)),
        // A task's taint's kind, a word closed list; never the integration or
        // the read, which say where a person keeps what they would not have
        // sent elsewhere.
        DomainEvent::TaskTainted(e) => put("taint", word(&e.kind)),
        // The design records: which cgroup limit a process reached, why the
        // gateway refused a connection, and what kinds of path a process created
        // that were protected. Each is a word of a closed vocabulary; never a
        // destination, an address, a path, a binding or a variable, which say
        // what the host confines and holds.
        DomainEvent::ProcessEnded(e) => {
            put("limit_reached", e.limit_reached.as_ref().and_then(word))
        }
        DomainEvent::EgressDenied(e) => put("reason", word(&e.reason)),
        DomainEvent::SandboxCoverChanged(e) => {
            put("outcome", word(&e.outcome));
            let mut kinds: Vec<String> = e.covers.iter().filter_map(|c| word(&c.kind)).collect();
            kinds.sort();
            kinds.dedup();
            put("kinds", Some(kinds.join(",")));
        }
        // Which settings are a person's own: how far a change reached, what it
        // took and what became of it, and no key.
        DomainEvent::SettingProposed(e) => {
            put("reach", word(&e.reach));
            put("needs", word(&e.needs));
        }
        DomainEvent::SettingApplied(e) => put("by", word(&e.by)),
        DomainEvent::SettingDismissed(e) => put("why", word(&e.why)),
        DomainEvent::ProtectedPathAttempt(e) => {
            let mut kinds: Vec<String> = e.paths.iter().filter_map(|p| word(&p.kind)).collect();
            kinds.sort();
            kinds.dedup();
            put("kinds", Some(kinds.join(",")));
        }
        DomainEvent::KernelDisplayProduced(e) => put(
            "media_types",
            Some(
                e.representations
                    .iter()
                    .map(|r| r.media_type.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        ),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::{
        ContentRef, GlobalSeq, OperationFailed, SchemaVersion, StreamRef, StreamSeq,
        ToolCallRequested, TurnCompleted, TurnStarted, UserMessageReceived,
    };
    use oath_core::ids::{OperationId, TurnId};
    use oath_core::operation::OperationStatus;
    use oath_core::sensitivity::Sensitivity;
    use oath_core::session::{LoopOutcome, TurnStatus};

    fn envelope(payload: DomainEvent, sensitivity: Sensitivity) -> EventEnvelope {
        let session = SessionId::generate();
        EventEnvelope {
            id: EventId::generate(),
            global_seq: GlobalSeq::new(7),
            stream: StreamRef::session(session),
            stream_seq: StreamSeq::new(7),
            event_type: payload.event_type(),
            schema_version: SchemaVersion::new(1),
            occurred_at: Timestamp::from_unix_nanos(5).unwrap(),
            recorded_at: Timestamp::from_unix_nanos(6).unwrap(),
            principal_id: None,
            session_id: Some(session),
            turn_id: None,
            task_id: None,
            agent_id: None,
            workspace_id: None,
            causation_id: None,
            correlation_id: None,
            payload,
            artifact_refs: Vec::new(),
            sensitivity,
        }
    }

    struct Lookup;
    impl SpanLookup for Lookup {
        fn started_at(&self, kind: SpanKind, _: &str) -> Option<Timestamp> {
            (kind == SpanKind::Turn).then(|| Timestamp::from_unix_nanos(1).unwrap())
        }
        fn is_child_agent(&self, _: AgentId) -> bool {
            false
        }
    }

    // METADATA is identities, status, timing and counts; a tool's name, an
    // error's text and every body are withheld.
    #[test]
    fn metadata_carries_no_attribute_and_no_body() {
        let call = envelope(
            DomainEvent::ToolCallRequested(ToolCallRequested {
                operation_id: OperationId::generate(),
                tool_name: "fs.read".into(),
                arguments: ContentRef::inline("{\"path\": \"secret-plans.txt\"}").unwrap(),
                place: None,
            }),
            Sensitivity::Normal,
        );
        let record = project_event(&call, ExportVisibility::Metadata, &NoLookup);
        assert!(record.attributes.is_empty());
        let text = serde_json::to_string(&record).unwrap();
        assert!(
            !text.contains("fs.read") && !text.contains("secret-plans"),
            "{text}"
        );
        assert_eq!(record.event_type, "tool.call.requested");
        assert_eq!(record.global_seq, 7);
        assert_eq!(record.trace_id, call.session_id.map(|s| s.to_string()));
    }

    // A call's counts of the reasoning it carried are measures, at every
    // visibility, as its tokens are; a call that carried none measures none.
    #[test]
    fn a_calls_carried_reasoning_is_counted_among_its_measures() {
        let completed = |carried| {
            envelope(
                DomainEvent::InferenceInvocationCompleted(
                    oath_core::event::InferenceInvocationCompleted {
                        invocation_id: oath_core::ids::InvocationId::generate(),
                        finish_reason: oath_core::inference::FinishReason::ToolCall,
                        usage: oath_core::inference::Usage::default(),
                        structured_output_mechanism: None,
                        error_class: None,
                        reasoning_carried: carried,
                        billing: None,
                        goes_on: false,
                    },
                ),
                Sensitivity::Normal,
            )
        };
        let carried = completed(oath_core::inference::ReasoningCarriedCounts::new(2, 1));
        for visibility in [ExportVisibility::Metadata, ExportVisibility::Safe] {
            let record = project_event(&carried, visibility, &NoLookup);
            assert_eq!(record.measures.reasoning_items_carried, Some(2));
            assert_eq!(record.measures.reasoning_items_withheld, Some(1));
        }
        let none = project_event(&completed(None), ExportVisibility::Metadata, &NoLookup);
        assert_eq!(none.measures.reasoning_items_carried, None);
        assert_eq!(none.measures.reasoning_items_withheld, None);
        let text = serde_json::to_string(&none).unwrap();
        assert!(!text.contains("reasoning_items"), "{text}");
    }

    // SAFE adds named fields, cut, and never a body, here the call's arguments.
    #[test]
    fn safe_adds_named_fields_and_never_a_body() {
        let call = envelope(
            DomainEvent::ToolCallRequested(ToolCallRequested {
                operation_id: OperationId::generate(),
                tool_name: "fs.read".into(),
                arguments: ContentRef::inline("{\"path\": \"secret-plans.txt\"}").unwrap(),
                place: None,
            }),
            Sensitivity::Normal,
        );
        let record = project_event(&call, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["tool_name"], "fs.read");
        let text = serde_json::to_string(&record).unwrap();
        assert!(!text.contains("secret-plans"), "{text}");

        let said = envelope(
            DomainEvent::UserMessageReceived(UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: ContentRef::inline("my bank password is hunter2").unwrap(),
                attachments: Vec::new(),
            }),
            Sensitivity::Normal,
        );
        let text = serde_json::to_string(&project_event(&said, ExportVisibility::Safe, &NoLookup))
            .unwrap();
        assert!(!text.contains("hunter2"), "{text}");

        let failed = envelope(
            DomainEvent::OperationFailed(OperationFailed {
                operation_id: OperationId::generate(),
                status: OperationStatus::Failed,
                error: "x".repeat(10_000),
            }),
            Sensitivity::Normal,
        );
        let record = project_event(&failed, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["error"].len(), MAX_ATTRIBUTE_CHARS);
    }

    // A plugin's telemetry carries no credential the secret gate's patterns
    // know, a failure's text holding one included, and none past the cut
    // either: the value is redacted before it is cut.
    #[test]
    fn a_recorded_credential_is_redacted_from_a_plugins_telemetry() {
        let token = format!("ghp_{}", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9");
        for error in [
            format!("the server refused the token {token}"),
            // Across the cut: what the cut leaves of it is no credential
            // the gate would know, so it is redacted before it is cut.
            format!("{} {token}", "x".repeat(MAX_ATTRIBUTE_CHARS - 12)),
        ] {
            let failed = envelope(
                DomainEvent::OperationFailed(OperationFailed {
                    operation_id: OperationId::generate(),
                    status: OperationStatus::Failed,
                    error,
                }),
                Sensitivity::Normal,
            );
            let record = project_event(&failed, ExportVisibility::Safe, &NoLookup);
            let text = serde_json::to_string(&record).unwrap();
            assert!(!text.contains("ghp_") && !text.contains("a1b2c3"), "{text}");
        }
        let failed = envelope(
            DomainEvent::OperationFailed(OperationFailed {
                operation_id: OperationId::generate(),
                status: OperationStatus::Failed,
                error: format!("the server refused the token {token}"),
            }),
            Sensitivity::Normal,
        );
        assert_eq!(
            project_event(&failed, ExportVisibility::Safe, &NoLookup).attributes["error"],
            "the server refused the token [secret redacted: a GitHub token]"
        );
    }

    // A sensitivity label flows into the export; an event classified above what
    // SAFE may emit carries no field at all.
    #[test]
    fn an_event_classified_sensitive_carries_no_field_even_at_safe() {
        for sensitivity in [Sensitivity::Sensitive, Sensitivity::SecretAdjacent] {
            let call = envelope(
                DomainEvent::ToolCallRequested(ToolCallRequested {
                    operation_id: OperationId::generate(),
                    tool_name: "fs.read".into(),
                    arguments: ContentRef::inline("{}").unwrap(),
                    place: None,
                }),
                sensitivity,
            );
            assert!(
                project_event(&call, ExportVisibility::Safe, &NoLookup)
                    .attributes
                    .is_empty()
            );
        }
    }

    // A span's start and end name it the same, its end carries when it began
    // and how it ended, so an exporter keeps nothing between batches.
    #[test]
    fn a_turns_span_is_opened_and_closed_with_its_start_time() {
        let turn = TurnId::generate();
        let started = envelope(
            DomainEvent::TurnStarted(TurnStarted {
                turn_id: turn,
                trigger_event_id: EventId::generate(),
                intent: None,
                budget_id: None,
            }),
            Sensitivity::Normal,
        );
        let mark = project_event(&started, ExportVisibility::Metadata, &Lookup)
            .span
            .unwrap();
        assert_eq!(mark.kind, SpanKind::Turn);
        assert_eq!(mark.phase, SpanPhase::Start);
        assert_eq!(mark.span_id, turn.to_string());
        assert_eq!(
            mark.parent_span_id,
            started.session_id.map(|s| s.to_string())
        );

        let completed = envelope(
            DomainEvent::TurnCompleted(TurnCompleted {
                turn_id: turn,
                status: TurnStatus::Completed,
                outcome: LoopOutcome::TurnComplete,
                ending: None,
                usage: None,
            }),
            Sensitivity::Normal,
        );
        let mark = project_event(&completed, ExportVisibility::Metadata, &Lookup)
            .span
            .unwrap();
        assert_eq!(mark.phase, SpanPhase::End);
        assert_eq!(mark.span_id, turn.to_string());
        assert_eq!(mark.status.as_deref(), Some("COMPLETED"));
        assert_eq!(mark.started_at, Timestamp::from_unix_nanos(1).ok());
    }

    // An archive ends a session's span, unless the session was closed, whose
    // close ended it.
    #[test]
    fn an_archive_ends_the_session_span_a_close_did_not() {
        let archived = |from| {
            let event = envelope(
                DomainEvent::SessionArchived(oath_core::event::SessionArchived {
                    session_id: SessionId::generate(),
                    archived_from: from,
                    archived_by: oath_core::principal::LOCAL_USER,
                    restore_id: None,
                }),
                Sensitivity::Normal,
            );
            project_event(&event, ExportVisibility::Metadata, &NoLookup).span
        };
        let mark = archived(oath_core::session::SessionStatus::Active).expect("a span end");
        assert_eq!(mark.kind, SpanKind::Session);
        assert_eq!(mark.phase, SpanPhase::End);
        assert_eq!(mark.status.as_deref(), Some("ARCHIVED"));
        assert!(
            archived(oath_core::session::SessionStatus::Completed).is_none(),
            "a closed session's span ended with its close"
        );
    }

    // A kernel's ending says why, and a display what kinds of thing it holds,
    // at SAFE; neither its text nor its artifacts' content is ever exported.
    #[test]
    fn a_kernel_s_ending_and_a_display_add_named_fields_and_never_the_display() {
        use oath_core::kernel::{DisplayMediaType, DisplayRepresentation};
        let ended = envelope(
            DomainEvent::KernelEnded(oath_core::event::KernelEnded::requested(
                oath_core::ids::KernelId::generate(),
                PrincipalId::generate(),
            )),
            Sensitivity::Normal,
        );
        let record = project_event(&ended, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["reason"], "REQUESTED");
        let display = envelope(
            DomainEvent::KernelDisplayProduced(oath_core::event::KernelDisplayProduced::new(
                oath_core::ids::KernelId::generate(),
                OperationId::generate(),
                0,
                vec![
                    DisplayRepresentation {
                        media_type: DisplayMediaType::TextHtml,
                        size: 30,
                        artifact_id: oath_core::ids::ArtifactId::generate(),
                    },
                    DisplayRepresentation {
                        media_type: DisplayMediaType::TextPlain,
                        size: 20,
                        artifact_id: oath_core::ids::ArtifactId::generate(),
                    },
                ],
                Some("account Quill-Ledger balance owed"),
            )),
            Sensitivity::Normal,
        );
        let record = project_event(&display, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["media_types"], "text/html,text/plain");
        let text = serde_json::to_string(&record).unwrap();
        assert!(!text.contains("Quill-Ledger"), "{text}");
        assert!(
            project_event(&display, ExportVisibility::Metadata, &NoLookup)
                .attributes
                .is_empty()
        );
    }

    // A limit reached, a refusal's reason and a protected path's kind are named
    // at SAFE; never the destination, the address, the path or the binding.
    #[test]
    fn sandbox_completions_records_add_words_and_never_what_they_name() {
        let ended = envelope(
            DomainEvent::ProcessEnded(oath_core::event::ProcessEnded {
                by_person: false,
                process_id: oath_core::ids::ProcessId::generate(),
                status: oath_core::process::ProcessStatus::Failed,
                exit_code: None,
                stdout_artifact_id: None,
                stderr_artifact_id: None,
                limit_reached: Some(oath_core::process::LimitReached::Memory),
            }),
            Sensitivity::Normal,
        );
        let record = project_event(&ended, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["limit_reached"], "MEMORY");
        let denied = envelope(
            DomainEvent::EgressDenied(oath_core::event::EgressDenied {
                process_id: oath_core::ids::ProcessId::generate(),
                operation_id: None,
                host: "internal-billing.example.com".into(),
                port: 443,
                address: Some("10.1.2.3".parse().unwrap()),
                reason: oath_core::egress::EgressDenialReason::AddressRefused,
                refusals: 1,
            }),
            Sensitivity::Normal,
        );
        let record = project_event(&denied, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["reason"], "ADDRESS_REFUSED");
        let text = serde_json::to_string(&record).unwrap();
        assert!(
            !text.contains("internal-billing") && !text.contains("10.1.2.3"),
            "{text}"
        );
        let attempt = envelope(
            DomainEvent::ProtectedPathAttempt(oath_core::event::ProtectedPathAttempt::new(
                oath_core::ids::ProcessId::generate(),
                oath_core::ids::WorkspaceId::generate(),
                None,
                &[
                    oath_core::event::ProtectedPathFound {
                        path: "secret-project/.git".into(),
                        kind: oath_core::sandbox::ProtectedPathKind::Git,
                        outcome: oath_core::sandbox::QuarantineOutcome::Moved,
                    },
                    oath_core::event::ProtectedPathFound {
                        path: "deploy/keys.pem".into(),
                        kind: oath_core::sandbox::ProtectedPathKind::Classified,
                        outcome: oath_core::sandbox::QuarantineOutcome::Moved,
                    },
                ],
            )),
            Sensitivity::Normal,
        );
        let record = project_event(&attempt, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["kinds"], "CLASSIFIED,GIT");
        let text = serde_json::to_string(&record).unwrap();
        assert!(
            !text.contains("secret-project") && !text.contains("keys.pem"),
            "{text}"
        );
    }

    // A taint's kind is exported at SAFE, and never its integration or its
    // read.
    #[test]
    fn a_taint_adds_its_kind_and_never_its_source() {
        let integration = oath_core::ids::ExtensionId::generate();
        let tainted = envelope(
            DomainEvent::TaskTainted(oath_core::event::TaskTainted {
                task_id: oath_core::ids::TaskId::generate(),
                kind: oath_core::task::TaintKind::PrivateData,
                source: oath_core::task::TaintSource::Integration(integration),
                operation_id: Some(OperationId::generate()),
                from_task_id: None,
            }),
            Sensitivity::Normal,
        );
        let record = project_event(&tainted, ExportVisibility::Safe, &NoLookup);
        assert_eq!(record.attributes["taint"], "PRIVATE_DATA");
        let text = serde_json::to_string(&record).unwrap();
        assert!(!text.contains(&integration.to_string()), "{text}");
    }

    #[test]
    fn a_batch_names_every_position_it_covers() {
        let events: Vec<EventEnvelope> = (0..3)
            .map(|_| {
                envelope(
                    DomainEvent::SessionClosed(oath_core::event::SessionClosed {
                        session_id: SessionId::generate(),
                    }),
                    Sensitivity::Normal,
                )
            })
            .collect();
        let batch = project_batch(&events, 6, ExportVisibility::Metadata, &NoLookup);
        assert_eq!(batch.format_version, EXPORT_FORMAT_VERSION);
        assert_eq!(batch.records.len(), 3);
        assert_eq!(batch.after_global_seq, 6);
        assert_eq!(batch.through_global_seq, 7);
        let empty = project_batch(&[], 9, ExportVisibility::Metadata, &NoLookup);
        assert_eq!((empty.after_global_seq, empty.through_global_seq), (9, 9));
    }
}
