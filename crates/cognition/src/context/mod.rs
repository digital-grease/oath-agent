//! The context compiler.
//!
//! The design splits compilation into two phases with routing in between:
//!
//! ```text
//! Context Demand / Preflight  →  Inference Requirements  →  Route  →  Final Compilation
//! ```
//!
//! [`demand`] is the first phase and [`compile`] the second, and they are
//! separate modules for the same reason [`oath_core::context::ContextDemand`]
//! and [`oath_core::context::ContextManifest`] are separate types: nothing
//! should be able to compile a final prompt against a model that has not been
//! chosen yet.
//!
//! # What builds
//!
//! V1 list, minus the parts whose subsystems do not exist:
//!
//! ```text
//! ContextFragment abstraction     built
//! mandatory priorities            built
//! simple token estimator          built
//! structured task state           built
//! recent transcript tail          built
//! artifact tool digests           built — bounded observations
//! ContextManifest                 built
//! retrieved memory gists          built
//! simple checkpoints              built, assembled from records
//!                                 by the runtime
//! ```
//!
//! The design adds [`gist`], the one extractor every tool's output goes through.
//!
//! The design ends "Do not block initial implementation on sophisticated optimization",
//! permits deterministic greedy selection. That is what [`compile`] does, and it is
//! deliberate rather than temporary-until-clever: leave ranking and optimization
//! unresolved, so a scoring formula invented here would be resolving an open decision
//! for convenience.

pub mod compile;
pub mod demand;
pub mod estimator;
pub mod fragment;
pub mod gist;
pub mod instructions;
pub mod requests;
pub mod user_constraints;

pub use compile::{CompiledContext, Compiler, TokenBudget};
pub use demand::plan_demand;
pub use estimator::{CharDivisorEstimator, TokenEstimator};
pub use fragment::{FragmentSource, Rendering, Situation};
