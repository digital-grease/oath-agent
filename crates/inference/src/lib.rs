//! The provider-neutral inference contract.
//!
//! # The rule this crate exists to enforce
//!
//! > The internal inference API belongs to the harness, not to OpenAI,
//! > Anthropic, Google, or an "OpenAI-compatible" wire format.
//!
//! The design says the same thing normatively. Nothing in [`contract`] mirrors a
//! vendor request or response shape; adapters translate semantic intent in both
//! directions.
//!
//! # Scope
//!
//! This crate ships the contract and one implementation of it: the deterministic
//! [`scripted`] test double that the design requires —
//!
//! > The test suite MUST support a provider-neutral scripted/fake model for
//! > deterministic agent-loop testing.
//!
//! Live provider adapters, the model catalog, health tracking, and routing
//! policy arrive. They are absent rather than stubbed, so no code can start
//! depending on a guess.

#![forbid(unsafe_code)]

pub mod contract;
pub mod error;
pub mod scripted;

pub use contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ModelConstraints,
    ProviderAdapter, SemanticContext, SemanticMessage, StreamEvent, ToolCall, ToolDescriptor,
};
pub use error::{ErrorClass, ProviderError, Retryability};
pub use scripted::{ScriptedModel, ScriptedResponse, ScriptedTurn};
