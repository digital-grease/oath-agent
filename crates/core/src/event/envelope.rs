//! The event envelope: causal metadata carried by every durable event.
//!
//! The design fixes the metadata set. Global ordering and timestamps are **not**
//! sufficient proof of causality, so [`NewEvent::causation_id`] is explicit and
//! separate from sequence and time.
//!
//! Two types exist because two things are true at different moments:
//!
//! * [`NewEvent`] is what a caller can know before commit.
//! * [`EventEnvelope`] is what the authoritative writer produces at commit, once
//!   it has assigned `global_seq`, settled `stream_seq`, and stamped
//!   `recorded_at`.
//!
//! Making them distinct types means no code path can fabricate a sequence number.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::payload::DomainEvent;
use super::stream::StreamRef;
use crate::artifact::ArtifactRef;
use crate::ids::{
    AgentId, CorrelationId, EventId, PrincipalId, SessionId, TaskId, TurnId, WorkspaceId,
};
use crate::sensitivity::Sensitivity;
use crate::time::Timestamp;

/// Committed storage order, assigned by the authoritative writer.
///
/// Useful for replay, projection watermarks, diagnostics, and export. It is
/// **not** sufficient to infer causality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct GlobalSeq(u64);

impl GlobalSeq {
    /// The sequence number of the first committed event.
    pub const FIRST: Self = Self(1);

    /// Wrap a raw sequence number.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw sequence number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next sequence number.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

impl fmt::Display for GlobalSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Position within one stream. Monotonic per stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct StreamSeq(u64);

impl StreamSeq {
    /// The position of a stream's first event.
    pub const FIRST: Self = Self(1);

    /// Wrap a raw position.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw position.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next position.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

impl fmt::Display for StreamSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An event payload's schema version.
///
/// Event schemas are versioned **independently** of the database schema,
/// historical bytes stay as written, and readers upcast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct SchemaVersion(u32);

impl SchemaVersion {
    /// The first version of any event schema.
    pub const V1: Self = Self(1);

    /// Wrap a raw version.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The raw version.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// A namespaced event type name, such as `session.created`.
///
/// The design fixes the namespace vocabulary (`session.*`, `turn.*`, `task.*`,
/// …). Names are lowercase, dot-separated, and stable: a rename is a new type,
/// never an edit to stored rows.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct EventType(String);

// Hand-written so deserialization goes through the validating constructor.
// A derived `Deserialize` on a `#[serde(transparent)]` newtype builds the value
// straight from the string, which would let a wire or storage path mint an
// `EventType` in a state `EventType::new` rejects — and `namespace()` would then
// return the whole malformed string.
impl<'de> Deserialize<'de> for EventType {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl EventType {
    /// Validate and wrap a type name.
    ///
    /// # Errors
    ///
    /// Returns [`EventTypeParseError`] when the name is not a dot-separated
    /// lowercase identifier with at least two segments.
    pub fn new(name: impl Into<String>) -> Result<Self, EventTypeParseError> {
        let name = name.into();
        let segments: Vec<&str> = name.split('.').collect();
        if segments.len() < 2 {
            return Err(EventTypeParseError(name));
        }
        let valid = segments.iter().all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        });
        if !valid {
            return Err(EventTypeParseError(name));
        }
        Ok(Self(name))
    }

    /// The type name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The leading namespace segment, e.g. `session` in `session.created`.
    #[must_use]
    pub fn namespace(&self) -> &str {
        self.0.split('.').next().unwrap_or(&self.0)
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventType({})", self.0)
    }
}

impl FromStr for EventType {
    type Err = EventTypeParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// An event type name that is not a dot-separated lowercase identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a valid event type; expected `namespace.name`")]
pub struct EventTypeParseError(String);

/// An event that has not yet been committed.
///
/// It carries no `global_seq` and no `recorded_at` because only the
/// authoritative writer can supply them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct NewEvent {
    /// Unique identity.
    ///
    /// Left [`NewEvent::UNASSIGNED`] by the builder and assigned at commit by
    /// the writer, from its identifier source. A caller that needs the identity
    /// before the commit, or wants a resubmission recognised as a duplicate,
    /// sets it with [`NewEventBuilder::id`] from its own source.
    pub id: EventId,
    /// The primary stream this event belongs to.
    pub stream: StreamRef,
    /// Optimistic concurrency: when set, the writer rejects the commit unless
    /// this is the stream's next position ("validate `stream_seq`"). When
    /// `None` the writer appends.
    pub expected_stream_seq: Option<StreamSeq>,
    /// When the source says the event happened.
    pub occurred_at: Timestamp,
    /// The principal on whose behalf the work was performed.
    pub principal_id: Option<PrincipalId>,
    /// The session this event belongs to, if any.
    pub session_id: Option<SessionId>,
    /// The turn this event belongs to, if any.
    pub turn_id: Option<TurnId>,
    /// The task this event belongs to, if any.
    pub task_id: Option<TaskId>,
    /// The agent that produced this event, if any.
    pub agent_id: Option<AgentId>,
    /// The workspace this event concerns, if any.
    pub workspace_id: Option<WorkspaceId>,
    /// The event that *directly caused* this one.
    pub causation_id: Option<EventId>,
    /// The broader activity this event belongs to (event model).
    pub correlation_id: Option<CorrelationId>,
    /// The typed payload.
    pub payload: DomainEvent,
    /// Bulk content lives here, never inline in the payload.
    pub artifact_refs: Vec<ArtifactRef>,
    /// Handling classification.
    pub sensitivity: Sensitivity,
}

impl NewEvent {
    /// The identity of an event whose identity the writer will assign.
    pub const UNASSIGNED: EventId = EventId::from_uuid(uuid::Uuid::nil());

    /// Start building an event on `stream` with `payload`.
    #[must_use]
    pub fn builder(
        stream: StreamRef,
        occurred_at: Timestamp,
        payload: DomainEvent,
    ) -> NewEventBuilder {
        NewEventBuilder {
            inner: Self {
                id: Self::UNASSIGNED,
                stream,
                expected_stream_seq: None,
                occurred_at,
                principal_id: None,
                session_id: None,
                turn_id: None,
                task_id: None,
                agent_id: None,
                workspace_id: None,
                causation_id: None,
                correlation_id: None,
                payload,
                artifact_refs: Vec::new(),
                sensitivity: Sensitivity::Normal,
            },
        }
    }

    /// The payload's type name.
    #[must_use]
    pub fn event_type(&self) -> EventType {
        self.payload.event_type()
    }

    /// The payload's schema version.
    #[must_use]
    pub fn schema_version(&self) -> SchemaVersion {
        self.payload.schema_version()
    }
}

/// Fluent builder for [`NewEvent`].
#[derive(Debug, Clone)]
pub struct NewEventBuilder {
    inner: NewEvent,
}

macro_rules! setter {
    ($(#[$doc:meta])* $name:ident, $field:ident, $ty:ty) => {
        $(#[$doc])*
        #[must_use]
        pub fn $name(mut self, value: $ty) -> Self {
            self.inner.$field = Some(value);
            self
        }
    };
}

impl NewEventBuilder {
    /// Override the generated event identity.
    #[must_use]
    pub fn id(mut self, value: EventId) -> Self {
        self.inner.id = value;
        self
    }

    setter!(
        /// Require the stream to be at this position, rejecting concurrent writers.
        expect_stream_seq, expected_stream_seq, StreamSeq
    );
    setter!(
        /// Attribute the event to a principal.
        principal, principal_id, PrincipalId
    );
    setter!(
        /// Attach the event to a session.
        session, session_id, SessionId
    );
    setter!(
        /// Attach the event to a turn.
        turn, turn_id, TurnId
    );
    setter!(
        /// Attach the event to a task.
        task, task_id, TaskId
    );
    setter!(
        /// Attribute the event to an agent.
        agent, agent_id, AgentId
    );
    setter!(
        /// Attach the event to a workspace.
        workspace, workspace_id, WorkspaceId
    );
    setter!(
        /// Record the event that directly caused this one.
        caused_by, causation_id, EventId
    );
    setter!(
        /// Group the event into a broader activity.
        correlated_with, correlation_id, CorrelationId
    );

    /// Reference an artifact holding bulk content for this event.
    #[must_use]
    pub fn artifact(mut self, reference: ArtifactRef) -> Self {
        self.inner.artifact_refs.push(reference);
        self
    }

    /// Classify the event's content.
    #[must_use]
    pub fn sensitivity(mut self, value: Sensitivity) -> Self {
        self.inner.sensitivity = value;
        self
    }

    /// Finish building.
    #[must_use]
    pub fn build(self) -> NewEvent {
        self.inner
    }
}

/// A committed event.
///
/// Immutable once written. Runtime components never rewrite one; explicit user
/// deletion is a separate, deliberate operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EventEnvelope {
    /// Unique identity.
    pub id: EventId,
    /// Committed storage order.
    pub global_seq: GlobalSeq,
    /// The primary stream.
    pub stream: StreamRef,
    /// Position within the stream.
    pub stream_seq: StreamSeq,
    /// The payload's type name, stored separately from the payload bytes.
    pub event_type: EventType,
    /// The payload's schema version at the time of writing.
    pub schema_version: SchemaVersion,
    /// When the source says the event happened.
    pub occurred_at: Timestamp,
    /// When the authoritative host committed it.
    pub recorded_at: Timestamp,
    /// The principal on whose behalf the work was performed.
    pub principal_id: Option<PrincipalId>,
    /// The session this event belongs to, if any.
    pub session_id: Option<SessionId>,
    /// The turn this event belongs to, if any.
    pub turn_id: Option<TurnId>,
    /// The task this event belongs to, if any.
    pub task_id: Option<TaskId>,
    /// The agent that produced this event, if any.
    pub agent_id: Option<AgentId>,
    /// The workspace this event concerns, if any.
    pub workspace_id: Option<WorkspaceId>,
    /// The event that directly caused this one.
    pub causation_id: Option<EventId>,
    /// The broader activity this event belongs to.
    pub correlation_id: Option<CorrelationId>,
    /// The typed payload, upcast to the current representation on read.
    pub payload: DomainEvent,
    /// Bulk content references.
    pub artifact_refs: Vec<ArtifactRef>,
    /// Handling classification.
    pub sensitivity: Sensitivity,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::payload::{ContentRef, DomainEvent, UserMessageReceived};
    use crate::ids::SessionId;

    #[test]
    fn event_type_names_are_validated() {
        assert!(EventType::new("session.created").is_ok());
        assert!(EventType::new("model_invocation.completed").is_ok());
        assert!(EventType::new("session").is_err());
        assert!(EventType::new("Session.Created").is_err());
        assert!(EventType::new("session..created").is_err());
        assert_eq!(EventType::new("turn.started").unwrap().namespace(), "turn");
    }

    #[test]
    fn deserializing_a_malformed_type_name_is_refused() {
        // A derived `Deserialize` on a transparent newtype would build the value
        // straight from the string, so the constructor's contract would hold on
        // one construction path and not the other.
        assert!(serde_json::from_str::<EventType>("\"session.created\"").is_ok());
        assert!(serde_json::from_str::<EventType>("\"\"").is_err());
        assert!(serde_json::from_str::<EventType>("\"no dots here\"").is_err());
        assert!(serde_json::from_str::<EventType>("\"Session.Created\"").is_err());
    }

    #[test]
    fn a_new_event_cannot_carry_a_sequence_number() {
        // The absence of `global_seq` on `NewEvent` is the invariant: only the
        // authoritative writer can assign committed order.
        let session = SessionId::generate();
        let event = NewEvent::builder(
            StreamRef::session(session),
            Timestamp::UNIX_EPOCH,
            DomainEvent::UserMessageReceived(UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: ContentRef::inline("hello").unwrap(),
                attachments: Vec::new(),
            }),
        )
        .session(session)
        .build();

        assert_eq!(event.event_type().as_str(), "session.user_message.received");
        assert_eq!(event.schema_version(), SchemaVersion::V1);
        assert!(event.expected_stream_seq.is_none());
    }

    #[test]
    fn builder_records_causation_separately_from_ordering() {
        let cause = EventId::generate();
        let event = NewEvent::builder(
            StreamRef::system(),
            Timestamp::UNIX_EPOCH,
            DomainEvent::TurnCompleted(super::super::payload::TurnCompleted {
                turn_id: crate::ids::TurnId::generate(),
                status: crate::session::TurnStatus::Completed,
                outcome: crate::session::LoopOutcome::TurnComplete,
                ending: None,
                usage: None,
            }),
        )
        .caused_by(cause)
        .build();
        assert_eq!(event.causation_id, Some(cause));
    }

    #[test]
    fn sequence_newtypes_advance() {
        assert_eq!(GlobalSeq::FIRST.next().get(), 2);
        assert_eq!(StreamSeq::FIRST.get(), 1);
    }
}
