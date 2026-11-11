//! Persistence for the agent harness.
//!
//! # Ownership
//!
//! This crate owns SQLite, the event ledger, current-state repositories, the
//! artifact catalog and store, and migrations, and the store's half of `oath
//! doctor` ([`doctor`]): its checks, which look and change nothing, and
//! `--repair`'s rebuild of a derived index. It depends on `oath-core` and
//! nothing else in the workspace.
//!
//! It also owns the evaluation store, `eval.db` ([`eval`]): another database
//! beside `state.db`, with migrations of its own, holding no operational
//! history, its held-out audit, and its forgetting of a deleted session.
//!
//! And it owns a session's lineage ([`lineage`]), the history a fork reads
//! through its ancestors' cuts; a task's taint ([`repository::taint`]), once per
//! kind and never cleared, and the taint a question was asked for; and what
//! could have written a folder's instruction file ([`repository::instruction`]).
//! Its constraint repository ([`repository::constraint`]) records a
//! `USER_EXPLICIT` constraint, a person's refusal, only from a person's
//! `approval.denied` on its own task's stream, and an instruction file's writers
//! count a root agent's patch only when its dispatch mark names that file as a
//! target, or names none. What a client attached to a session may read of the
//! artifacts by identity is judged here too ([`artifact::named_in_session`]):
//! what the session's lineage names, and what a change set its agents made
//! names. What references an artifact at all is one walk,
//! [`artifact::references`], by which the catalog's refusal to forget a record,
//! a session's deletion and the collection at a host's start
//! ([`artifact::collection`]) all judge; the collection removes, record and
//! blob, what nothing references and nothing pins, past its grace, and keeps its
//! cursor. Added migration 0041: an MCP tool's definition digest and the digest
//! a person accepted, and an instruction file's content as read and as accepted,
//! which the walk reads; nothing writes them. Added doctor's
//! `socket_restriction_unavailable`, information, which the runtime's half
//! reports from the kernel's probe. Its fifth made the host's own files its
//! user's alone: [`paths::secure_root`] makes a root of the host's directories,
//! and a store's own directory wherever [`Database::open`] opens one, `0700`,
//! refuses a link or another user's, and tightens one open to others; the store
//! refuses to open on a filesystem whose shared memory SQLite documents as
//! unsafe for its write-ahead log and opens with a warning on FUSE; an
//! artifact's blob is durable, its directory and a new shard's parent synced,
//! before the record naming it, and a full disk at its write leaves nothing
//! half-written; and doctor's `data_directory_exposed`, `disk_space_low` and
//! `filesystem_unsafe`, the last a defect. Its sixth added doctor's
//! `grant_public_suffix`, information: an active grant or a standing rule not
//! withdrawn whose scope names a wildcard on a public suffix, which the broker
//! no longer honours. Its eighth writes a tool's definition digest at every
//! listing and what was accepted only when a listing accepts it, keeping what is
//! stored otherwise, so a listing never undoes an acceptance; added migration
//! 0042, the definition a person accepted kept beside the one listed; the
//! mutation that accepts tools at the digest listed now, refusing its whole
//! commit at any other; and the selections of a session's every task. Its
//! eleventh added doctor's `environment_linked_to_cache`, information: the
//! managed runtime or an environment holding files that are `uv`'s cache's own,
//! which the runtime's half reports and the host makes again at its next use.
//! Its ninth writes an instruction file's content as read and as accepted, which
//! 0041 added; added migration 0043, a project's local server's program kept
//! beside its configuration as its digest covers it, each file and digest, so a
//! launch refused for a change names the file; and
//! [`repository::policy::list_in_force`], every rule not withdrawn, from which a
//! sign-in as another account to a remote MCP server judges the standing answers
//! given for it. Added migration 0044, undo's eight tables, and their bare
//! repositories in [`repository::restore`]: a folder's scans, its restore
//! points, the restore store's blobs and what holds them, and a person's restore
//! with the restore points it undoes and the paths it may write, each record
//! validated as it is written and nothing writing them yet; a restore's plan,
//! which the one reference walk reads; and a session's deletion that would leave
//! a restore point or a journal naming it failing at its commit. The restore
//! store's blobs and their writing are 's.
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
//! It is also the only way to remove from it, once: a person's deletion of a
//! session ([`EventWriter::delete_session`], [`deletion`]), which removes the
//! session's history with every record naming it and leaves a tombstone, in
//! one transaction, the tombstone read by `oath doctor`.
//!
//! # Logical stores stay distinct
//!
//! Physical co-location in one SQLite file does not erase interface boundaries.
//! The repositories in [`repository`] are separate types with separate
//! responsibilities even though they share a database.

#![forbid(unsafe_code)]

pub mod artifact;
pub mod db;
pub mod deletion;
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
    CommittedEvent, DeferredCause, DeletedSession, EventQuery, EventStore, EventWriter,
    SqliteEventStore, StateMutation,
};
