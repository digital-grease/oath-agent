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
//! The router reads what the compiler demands, and the compiler consumes the
//! selected route's model constraints, so if each crate owned its own half the
//! two would depend on each other. The shared contracts sit in `core` instead,
//! neither crate depends on the other, and
//! `scripts/check_dependency_direction.py` enforces it.
//!
//! # Scope
//!
//! * [`context`]: the two-phase compiler, a pre-route [`context::plan_demand`]
//!   and a post-route [`context::Compiler`] that returns `ContextUnsatisfied`
//!   rather than silently evicting mandatory material.
//! * [`task`]: validation of model-produced task-state proposals, which is
//!   where the rule that a proposal cannot amend a contract is enforced at the
//!   boundary where a model's JSON becomes a typed change.
//! * [`memory`]: memory policy without storage or a model: the secret gate,
//!   the "remember" phrase, confidence and evidence families, the rules
//!   curator, and ranking. The ranking and confidence numbers are provisional.
//!   The secret gate's patterns are `oath-core`'s (`oath_core::secret::screen`
//!   and `redact`), which the gate calls, so a call the host sends off it and
//!   every export are judged by the same list.
//! * [`context`]: the compiler v2: mandatory fragments priced at their
//!   cheapest rendering, optional ones spent from a recorded cap, reasons that
//!   name the class, the rank and the limit, and a stable-prefix fingerprint
//!   over the fragments marked stable; and the gist extractor every tool's
//!   output goes through.
//! * [`context`]: the baseline compiler an evaluation lab compiles with when
//!   it switches the context compiler off: the task record and the recent tail,
//!   each at its fullest rendering or not at all.
//! * [`context`]: an image's place in the budgets and the route it asks for.
//! * [`context`]: which instruction files apply to an agent's work and what
//!   each is to the compiler.
//! * [`context`]: the person's constraints, the task's terms they gave and
//!   what they refused, as one fragment at their own standing above a
//!   trusted project's instruction files, which of a task's constraints are
//!   theirs decided by provenance alone; and an instruction file's sentence
//!   stating that order.
//! * [`context`]: a demand whose context would carry an image classed
//!   `SENSITIVE` or `SECRET_ADJACENT` requires a route that stays on the
//!   host.
//! * [`context`]: the person's earlier words a checkpoint covers, one P2
//!   fragment at the transcript's standing, newest first and each whole
//!   within a budget, the newest few of the rest as excerpts with their
//!   identities and the others counted, so the fragment is bounded however
//!   long the session, and a cheaper rendering for a route too small for them.
//! * [`context`]: each compiled message carries whether its fragment is
//!   stable, `SemanticMessage::stable`, so a renderer can put the stable
//!   fragments of its user input first and mark them for a provider's
//!   prompt cache; the order compiled, and every fragment's standing, are
//!   unchanged.
//!
//! # What is deliberately absent
//!
//! Context checkpoints are assembled by the runtime, which holds the records
//! they are made from (`oath_runtime::checkpoint`); this crate holds no
//! storage. The design leaves the optimization algorithm unresolved.

#![forbid(unsafe_code)]

pub mod context;
pub mod memory;
pub mod task;

pub use context::{
    CharDivisorEstimator, CompiledContext, Compiler, FragmentSource, Rendering, Situation,
    TokenBudget, TokenEstimator, plan_demand,
};
pub use task::{ProposalRejection, TaskStateProposal};
