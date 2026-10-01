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
//! # What this crate ships
//!
//! Delivered the [`contract`] and one implementation of it: the deterministic
//! [`scripted`] test double that the design requires —
//!
//! > The test suite MUST support a provider-neutral scripted/fake model for
//! > deterministic agent-loop testing.
//!
//! The design adds the layer around an adapter that the agent loop needs before
//! it can drive one: a [`catalog`] of registered deployments and a deterministic
//! [`routing::Router`] that produces an auditable
//! [`RouteDecision`](oath_core::inference::RouteDecision) with every candidate
//! it excluded and why. [`script`] gives the scripted model a serialized form,
//! so the CLI can drive a session without a live provider.
//!
//! # No live provider adapter yet
//!
//! The design lists "one provider adapter" among deliverables puts a "second
//! provider adapter". The design builds everything around the adapter — the
//! registry, the hard filter, the reasoning-level rule, the invocation
//! lifecycle, usage accounting, normalized error handling — and registers the
//! scripted model behind it. A live vendor adapter needs an HTTP stack and the
//! credential path that puts in the inference broker, neither of which exists
//! yet, and adding it here would make the acceptance suite depend on a network.
//!
//! That is a **recorded deferral**, not an omission: the boundary is built and
//! exercised, and the milestone that adds a live adapter changes what is
//! registered rather than what surrounds it.
//!
//! Model catalog discovery, health tracking, quota, stickiness, and the fallback
//! chain likewise arrive.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod contract;
pub mod error;
pub mod fallback;
pub mod routing;
pub mod script;
pub mod scripted;
pub mod validation;

pub use catalog::{ModelRegistry, RegisteredDeployment};
pub use contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ModelConstraints,
    ProviderAdapter, SemanticContext, SemanticMessage, StreamEvent, ToolCall, ToolDescriptor,
};
pub use error::{ErrorClass, ProviderError, Retryability};
pub use routing::{Router, RoutingError, RoutingPermissions, output_mechanism};
pub use script::{ScriptFile, ScriptedTurnFile};
pub use scripted::{ScriptedModel, ScriptedResponse, ScriptedTurn};
