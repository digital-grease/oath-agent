//! Event streams.
//!
//! An event has exactly one primary stream but may reference many related
//! identities. `stream_seq` is monotonically increasing within one stream,
//! which makes the stream the unit of optimistic concurrency for the
//! authoritative writer.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{
    AgentId, GrantId, InvocationId, MemoryId, OperationId, SessionId, TaskId, TurnId, WorkspaceId,
};

/// The kind of entity a stream tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
// Deliberately *not* `#[non_exhaustive]`: a storage or projection backend must
// handle every stream kind, so adding one should break those backends at
// compile time rather than at read time.
pub enum StreamKind {
    /// One durable session.
    Session,
    /// One user-visible continuation cycle.
    Turn,
    /// One durable responsibility contract.
    Task,
    /// One reasoning worker.
    Agent,
    /// One workspace view.
    Workspace,
    /// One effectful host action.
    Operation,
    /// One canonical memory record.
    Memory,
    /// One capability grant's authority lifecycle.
    Capability,
    /// One model invocation.
    Inference,
    /// One extension, named by its opaque `ExtensionId`.
    Extension,
    /// Host-wide events with no narrower subject: startup, recovery, shutdown.
    System,
}

impl StreamKind {
    /// The stable storage/wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Session => "SESSION",
            Self::Turn => "TURN",
            Self::Task => "TASK",
            Self::Agent => "AGENT",
            Self::Workspace => "WORKSPACE",
            Self::Operation => "OPERATION",
            Self::Memory => "MEMORY",
            Self::Capability => "CAPABILITY",
            Self::Inference => "INFERENCE",
            Self::Extension => "EXTENSION",
            Self::System => "SYSTEM",
        }
    }

    /// Every stream kind, for exhaustive storage-vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Session,
            Self::Turn,
            Self::Task,
            Self::Agent,
            Self::Workspace,
            Self::Operation,
            Self::Memory,
            Self::Capability,
            Self::Inference,
            Self::Extension,
            Self::System,
        ]
    }
}

impl fmt::Display for StreamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for StreamKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::all()
            .iter()
            .copied()
            .find(|k| k.label() == s)
            .ok_or_else(|| DomainError::UnknownVariant {
                kind: "StreamKind",
                value: s.to_owned(),
            })
    }
}

/// The opaque identity of one stream.
///
/// Held as the canonical textual form of the subject's typed identifier so that
/// storage needs exactly two columns (`stream_kind`, `stream_id`) and reading a
/// row back never loses information. Construction goes through the typed
/// constructors on [`StreamRef`], so a `StreamId` is never assembled ad hoc.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct StreamId(String);

impl StreamId {
    /// The textual identity.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The primary stream an event belongs to.
///
/// There is deliberately no artifact stream: artifacts are immutable and have no
/// lifecycle of their own, so they are *referenced* by events
/// (`EventEnvelope::artifact_refs`) rather than being an event subject.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct StreamRef {
    kind: StreamKind,
    id: StreamId,
}

/// The single well-known identity used by [`StreamKind::System`] streams.
const SYSTEM_STREAM_ID: &str = "system";

macro_rules! stream_ctor {
    ($(#[$doc:meta])* $ctor:ident, $accessor:ident, $kind:expr, $ty:ty) => {
        $(#[$doc])*
        #[must_use]
        pub fn $ctor(id: $ty) -> Self {
            Self { kind: $kind, id: StreamId(id.to_string()) }
        }

        $(#[$doc])*
        ///
        /// Returns `None` when the stream is of a different kind.
        #[must_use]
        pub fn $accessor(&self) -> Option<$ty> {
            if self.kind == $kind { self.id.0.parse().ok() } else { None }
        }
    };
}

impl StreamRef {
    stream_ctor!(
        /// A session stream.
        session, session_id, StreamKind::Session, SessionId
    );
    stream_ctor!(
        /// A turn stream.
        turn, turn_id, StreamKind::Turn, TurnId
    );
    stream_ctor!(
        /// A task stream.
        task, task_id, StreamKind::Task, TaskId
    );
    stream_ctor!(
        /// An agent stream.
        agent, agent_id, StreamKind::Agent, AgentId
    );
    stream_ctor!(
        /// A workspace stream.
        workspace, workspace_id, StreamKind::Workspace, WorkspaceId
    );
    stream_ctor!(
        /// An operation stream.
        operation, operation_id, StreamKind::Operation, OperationId
    );
    stream_ctor!(
        /// A memory stream.
        memory, memory_id, StreamKind::Memory, MemoryId
    );
    stream_ctor!(
        /// A capability-grant stream.
        capability, grant_id, StreamKind::Capability, GrantId
    );
    stream_ctor!(
        /// An inference-invocation stream.
        inference, invocation_id, StreamKind::Inference, InvocationId
    );
    stream_ctor!(
        /// An extension's stream, named by its opaque identity.
        extension, extension_id, StreamKind::Extension, crate::ids::ExtensionId
    );

    /// The host-wide system stream.
    #[must_use]
    pub fn system() -> Self {
        Self {
            kind: StreamKind::System,
            id: StreamId(SYSTEM_STREAM_ID.to_owned()),
        }
    }

    /// Rebuild a reference read back from storage.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for an empty identity and
    /// [`DomainError::StreamKindMismatch`] when the identity does not parse as
    /// the identifier type the kind requires.
    pub fn from_parts(kind: StreamKind, id: &str) -> Result<Self, DomainError> {
        if id.is_empty() {
            return Err(DomainError::Empty { field: "stream_id" });
        }
        let ok = match kind {
            StreamKind::Session => id.parse::<SessionId>().is_ok(),
            StreamKind::Turn => id.parse::<TurnId>().is_ok(),
            StreamKind::Task => id.parse::<TaskId>().is_ok(),
            StreamKind::Agent => id.parse::<AgentId>().is_ok(),
            StreamKind::Workspace => id.parse::<WorkspaceId>().is_ok(),
            StreamKind::Operation => id.parse::<OperationId>().is_ok(),
            StreamKind::Memory => id.parse::<MemoryId>().is_ok(),
            StreamKind::Capability => id.parse::<GrantId>().is_ok(),
            StreamKind::Inference => id.parse::<InvocationId>().is_ok(),
            StreamKind::System => id == SYSTEM_STREAM_ID,
            // Named by an extension's opaque identity.
            StreamKind::Extension => id.parse::<crate::ids::ExtensionId>().is_ok(),
        };
        if !ok {
            return Err(DomainError::StreamKindMismatch {
                kind: kind.label(),
                id: id.to_owned(),
            });
        }
        Ok(Self {
            kind,
            id: StreamId(id.to_owned()),
        })
    }

    /// The stream's kind.
    #[must_use]
    pub const fn kind(&self) -> StreamKind {
        self.kind
    }

    /// The stream's opaque identity.
    #[must_use]
    pub const fn id(&self) -> &StreamId {
        &self.id
    }
}

impl fmt::Display for StreamRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.label(), self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_constructors_round_trip_through_storage_parts() {
        let session = SessionId::generate();
        let stream = StreamRef::session(session);
        assert_eq!(stream.kind(), StreamKind::Session);
        assert_eq!(stream.session_id(), Some(session));

        let rebuilt = StreamRef::from_parts(stream.kind(), stream.id().as_str()).unwrap();
        assert_eq!(rebuilt, stream);
    }

    #[test]
    fn accessors_reject_a_mismatched_kind() {
        let stream = StreamRef::task(TaskId::generate());
        assert!(stream.session_id().is_none());
        assert!(stream.task_id().is_some());
    }

    #[test]
    fn from_parts_rejects_an_identity_of_the_wrong_kind() {
        let task = TaskId::generate().to_string();
        let err = StreamRef::from_parts(StreamKind::Session, &task).unwrap_err();
        assert!(matches!(err, DomainError::StreamKindMismatch { .. }));
        assert!(StreamRef::from_parts(StreamKind::Session, "").is_err());
    }

    #[test]
    fn system_stream_has_a_stable_identity() {
        assert_eq!(StreamRef::system().id().as_str(), "system");
        assert_eq!(
            StreamRef::from_parts(StreamKind::System, "system").unwrap(),
            StreamRef::system()
        );
        assert!(StreamRef::from_parts(StreamKind::System, "other").is_err());
    }

    #[test]
    fn every_stream_kind_label_round_trips() {
        for kind in StreamKind::all() {
            assert_eq!(kind.label().parse::<StreamKind>().unwrap(), *kind);
        }
        assert!("NOPE".parse::<StreamKind>().is_err());
    }
}
