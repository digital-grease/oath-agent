//! Task and working-state logic.
//!
//! The *records* live in `oath-core` and their *storage* in `oath-store`; what
//! lives here is the reasoning about them, which is the validation a
//! model-produced proposal has to survive.
//!
//! Agent working memory is deliberately absent. It is kept separate from
//! `TaskState` and non-authoritative for coordination: the runtime keeps it as
//! each agent's own disposable notes, which nothing but that agent's own
//! compilations reads, so it never becomes a second authoritative `TaskState`.

pub mod proposal;

pub use proposal::{ProposalRejection, TaskStateProposal};
