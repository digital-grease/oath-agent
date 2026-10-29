//! Persistence for the agent harness.
//!
//! # Ownership
//!
//! This crate owns SQLite, the event ledger, current-state repositories, the
//! artifact catalog and store, and migrations, and the checks `oath doctor`
//! makes of them ([`doctor`]). It depends on `oath-core` and nothing else in the
//! workspace.
//!
//! It also owns the evaluation store, `eval.db` ([`eval`]): another database
//! beside `state.db`, with migrations of its own, holding no operational
//! history.
//!
//! # The shape of the thing
//!
//! This is **not** pure event sourcing and **not** plain mutable tables. It is
//! an immutable causal ledger *plus* transactionally updated materialized
//! current-state tables.
//!
//! ```text
//! BEGIN
//!   INSERT event  task.state.updated
//!   UPDATE tasks  SET status = 'COMPLETED'
//! COMMIT
//!   → publish to live subscribers
//! ```
//!
//! Both halves commit together or neither does, and a subscriber never sees an
//! uncommitted event (event model).
//!
//! # One writer
//!
//! The host funnels authoritative writes through one writer. [`EventWriter`] is
//! that writer, and it is the only way to append to the ledger. Callers do not
//! get a `Connection`; they submit typed [`StateMutation`] values, so no caller
//! can issue arbitrary SQL against canonical state.
//!
//! # Logical stores stay distinct
//!
//! Physical co-location in one SQLite file does not erase interface boundaries.
//! The repositories in [`repository`] are separate types with separate
//! responsibilities even though they share a database.

#![forbid(unsafe_code)]

pub mod artifact;
pub mod db;
pub mod doctor;
pub mod error;
pub mod eval;
pub mod event;
pub mod lineage;
pub mod migration;
pub mod paths;
pub mod repository;

pub use db::{Database, DatabaseConfig, SynchronousMode};
pub use error::{StoreError, StoreResult};
pub use event::{
    CommittedEvent, DeferredCause, EventQuery, EventStore, EventWriter, SqliteEventStore,
    StateMutation,
};
