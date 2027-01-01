//! Transient events: on the live bus, never in the ledger.
//!
//! A transient event is droppable by design: a slow reader may miss one,
//! and nothing that decides anything reads one. Its name is a live-bus
//! label, not a durable identifier, and what it says is always said again
//! durably when its work completes: a model's text by the invocation's
//! completion and the message it produced, and a command's output by its result.

use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, InvocationId, OperationId, SessionId, TurnId};

/// A transient event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TransientEvent {
    /// Text a model call produced, as it arrives.
    ModelTextDelta(ModelTextDelta),
    /// What a model said beside its answer as it worked, as it arrives.
    ModelThinkingDelta(ModelThinkingDelta),
    /// What a command, or an execution's code, printed last as it runs.
    OperationOutput(OperationOutput),
}

impl TransientEvent {
    /// The session it concerns.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        match self {
            Self::ModelTextDelta(delta) => delta.session_id,
            Self::ModelThinkingDelta(delta) => delta.session_id,
            Self::OperationOutput(output) => output.session_id,
        }
    }

    /// The turn it belongs to, where it is a turn's.
    #[must_use]
    pub const fn turn_id(&self) -> Option<TurnId> {
        match self {
            Self::ModelTextDelta(delta) => Some(delta.turn_id),
            Self::ModelThinkingDelta(delta) => Some(delta.turn_id),
            Self::OperationOutput(output) => output.turn_id,
        }
    }

    /// The agent whose work it is.
    #[must_use]
    pub const fn agent_id(&self) -> AgentId {
        match self {
            Self::ModelTextDelta(delta) => delta.agent_id,
            Self::ModelThinkingDelta(delta) => delta.agent_id,
            Self::OperationOutput(output) => output.agent_id,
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

/// What a model said beside its answer as it worked, as it arrives
/// (`ModelThinkingDelta`).
///
/// Partial, as [`ModelTextDelta`] is. What it wrote for the person is recorded
/// once its call completes; its reasoning, a provider's summary of it or a
/// server's own words of it, is shown and kept nowhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelThinkingDelta {
    /// The session.
    pub session_id: SessionId,
    /// The turn.
    pub turn_id: TurnId,
    /// The agent whose call it is.
    pub agent_id: AgentId,
    /// The call, so a reader can tell one attempt's from another's.
    pub invocation_id: InvocationId,
    /// Which of the two it is.
    pub said: Thinking,
    /// The text, as the provider sent it.
    pub text: String,
}

/// The last of what a command, or an execution's code, has printed as it runs (`OperationOutput`).
///
/// The whole of what is told of it at once, in place of what was told before: a reader that missed some is no worse
/// off with the next. Its secrets' values are taken out of it as they are of its result, which says it all once
/// it ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationOutput {
    /// The session.
    pub session_id: SessionId,
    /// The turn, where it is a turn's: an agent program's command is none's.
    pub turn_id: Option<TurnId>,
    /// The agent whose command it is, or that gave the program its task.
    pub agent_id: AgentId,
    /// The command.
    pub operation_id: OperationId,
    /// What it printed last, from the start of a line where one begins there.
    pub text: String,
}

/// What a model says beside its answer. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Thinking {
    /// What it writes for the person as it works: what it is about to do, or
    /// has found.
    Progress,
    /// Its reasoning, summarized by its provider or as its server gives it.
    Reasoning,
}
