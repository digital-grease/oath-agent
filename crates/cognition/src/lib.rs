//! Memory, retrieval, context compilation, and task/working-state logic.
//!
//! # Ownership
//!
//! This crate owns memory policy, memory curation contracts, retrieval, the
//! context compiler, and task/working-state logic.
//!
//! # Why the types it operates on live elsewhere
//!
//! `oath_core::context::ContextDemand`, `oath_core::context::ContextManifest`,
//! `oath_core::context::SemanticContext`, `oath_core::inference::ModelConstraints`,
//! `oath_core::task::Task` and its state all live in `oath-core`, because both
//! the compiler here and the router in `oath-inference` need them.
//!
//! That placement resolves a conflict in the design suite:
//! `inference` a dependency on "cognition semantic context contracts", while
//! dependency graph makes the two siblings with no edge between them, the final
//! context compiler to consume the selected route's model constraints. Prose and
//! diagram cannot both hold. The shared contracts sit in `core`, both crates depend
//! only on `core`, edge set is what `scripts/check_dependency_direction.py`
//! enforces.
//!
//! # Scope
//!
//! * [`context`] — the two-phase compiler: a pre-route [`context::plan_demand`] and
//!   a post-route [`context::Compiler`] that returns `ContextUnsatisfied` rather
//!   than silently evicting mandatory material;
//! * [`task`] — validation of model-produced task-state proposals, which is
//!   where rule that a proposal cannot amend a contract is enforced at the boundary
//!   where a model's JSON becomes a typed change.
//!
//! # What is deliberately absent
//!
//! Memory. `oath_core::ids::MemoryId` and the locked epistemic ordering exist in
//! `core`; formation, consolidation, retrieval, and injection arrive, and the
//! context checkpoints and compaction that the design describes arrive. Leave the
//! ranking and optimization algorithms unresolved, so an interface for them now
//! would be guessing at a signature rather than recording a decision.

#![forbid(unsafe_code)]

pub mod context;
pub mod task;

pub use context::{
    CharDivisorEstimator, CompiledContext, Compiler, FragmentSource, Rendering, Situation,
    TokenBudget, TokenEstimator, plan_demand,
};
pub use task::{ProposalRejection, TaskStateProposal};
