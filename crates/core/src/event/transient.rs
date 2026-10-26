//! Transient events: on the live bus, never in the ledger.
//!
//! A transient event is droppable by design: a slow reader may miss one,
//! and nothing that decides anything reads one. Its name is a live-bus
//! label, not a durable identifier, and what it says is always said again
//! durably when its work completes: a model's text by the invocation's
//! completion and the message it produced.

use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, InvocationId, SessionId, TurnId};

/// A transient event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TransientEvent {
    /// Text a model call produced, as it arrives.
    ModelTextDelta(ModelTextDelta),
}

impl TransientEvent {
    /// The session it concerns.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        match self {
            Self::ModelTextDelta(delta) => delta.session_id,
        }
    }

    /// The turn it belongs to.
    #[must_use]
    pub const fn turn_id(&self) -> TurnId {
        match self {
            Self::ModelTextDelta(delta) => delta.turn_id,
        }
    }

    /// The agent whose work it is.
    #[must_use]
    pub const fn agent_id(&self) -> AgentId {
        match self {
            Self::ModelTextDelta(delta) => delta.agent_id,
        }
    }
}

/// Text a model call produced, as it arrives (`ModelTextDelta`).
///
/// Partial and never final: a call that fails, is cancelled or is retried on
/// another route produced text no completion confirms, and a reader that has
/// the invocation's completion holds what the call said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTextDelta {
    /// The session.
    pub session_id: SessionId,
    /// The turn.
    pub turn_id: TurnId,
    /// The agent whose call it is.
    pub agent_id: AgentId,
    /// The call, so a reader can tell one attempt's text from another's.
    pub invocation_id: InvocationId,
    /// The text, as the provider sent it.
    pub text: String,
}
