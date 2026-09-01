//! Memory, retrieval, context compilation, and task/working-state logic.
//!
//! # Ownership
//!
//! This crate owns memory policy, memory curation contracts, retrieval, the
//! context compiler, and task/working-state logic.
//!
//! # Why it is empty at
//!
//! The *types* this crate will operate on — `oath_core::context::ContextDemand`,
//! `oath_core::context::ContextManifest`, `oath_core::task::Task` and its
//! plan and constraints — live in `oath-core`, because both the compiler here
//! and the router in `oath-inference` need them.
//!
//! That placement resolves a conflict in the design suite:
//! `inference` a dependency on "cognition semantic context contracts", while
//! dependency graph makes the two siblings with no edge between them, the final
//! context compiler to consume the selected route's model constraints. Prose and
//! diagram cannot both hold. The shared contracts sit in `core`, both crates
//! depend only on `core`, edge set is what
//! `scripts/check_dependency_direction.py` enforces.
//!
//! The *logic* — recall planning, fragment selection, fidelity choice, budget
//! allocation, curation — arrives, and 7. Leave the ranking and optimization
//! algorithms unresolved, so writing an interface for them now would be guessing
//! at a signature rather than recording a decision.

#![forbid(unsafe_code)]
