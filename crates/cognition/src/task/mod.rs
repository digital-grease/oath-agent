//! Task and working-state logic.
//!
//! The design gives this crate "task/working state logic", is its specification.
//! The *records* live in `oath-core` and their *storage* in `oath-store`; what
//! lives here is the reasoning about them — which is, at, the validation a
//! model-produced proposal has to survive.
//!
//! Agent working memory is deliberately absent. Separate from `TaskState` and
//! non-authoritative for coordination, has no consumer for it: adding a store
//! now would be building the second authoritative `TaskState` the baseline's
//! second invariant forbids.

pub mod proposal;

pub use proposal::{ProposalRejection, TaskStateProposal};
