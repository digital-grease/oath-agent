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
//! through its ancestors' cuts; a task's taint ([`repository::taint`]), once
//! per kind and never cleared, and the taint a question was asked for; and what
//! could have written a folder's instruction file
//! ([`repository::instruction`]). Its constraint repository
//! ([`repository::constraint`]) records a `USER_EXPLICIT` constraint, a
//! person's refusal, only from a person's `approval.denied` on its own task's
//! stream, and an instruction file's writers count a root agent's patch only
//! when its dispatch mark names that file as a target, or names none. What a
//! client attached to a session may read of the artifacts by identity is judged
//! here too ([`artifact::named_in_session`]): what the session's lineage names,
//! and what a change set its agents made names. What references an artifact at
//! all is one walk, [`artifact::references`], by which the catalog's refusal to
//! forget a record, a session's deletion and the collection at a host's start
//! ([`artifact::collection`]) all judge; the collection removes, record and
//! blob, what nothing references and nothing pins, past its grace, and keeps
//! its cursor.
//!
//! The host's own files are its user's alone: [`paths::secure_root`] makes a
//! root of the host's directories, and a store's own directory wherever
//! [`Database::open`] opens one, `0700`, refuses a link or another user's, and
//! tightens one open to others. The store refuses to open on a filesystem whose
//! shared memory SQLite documents as unsafe for its write-ahead log and opens
//! with a warning on FUSE; an artifact's blob is durable, its directory and a
//! new shard's parent synced, before the record naming it, and a full disk at
//! its write leaves nothing half-written. Among doctor's findings are
//! `data_directory_exposed`, `disk_space_low` and `filesystem_unsafe`, the last
//! a defect; `socket_restriction_unavailable`, information, which the runtime's
//! half reports from the kernel's probe; `grant_public_suffix`, information: an
//! active grant or a standing rule not withdrawn whose scope names a wildcard
//! on a public suffix, which the broker no longer honours; and
//! `environment_linked_to_cache`, information: the managed runtime or an
//! environment holding files that are `uv`'s cache's own, which the runtime's
//! half reports and the host makes again at its next use; and
//! `deployment_serves_less`, information: a deployment whose server refused part
//! of how its turns are sent.
//! [`doctor::FindingKind`] names the machine's ten, `sandbox_unavailable` to
//! `configuration_changed`, each with its weight, which the runtime's machine
//! checks report, and [`repository::workspace::root_paths`] reads every
//! folder's root, which `oath doctor --redact` replaces by a digest.
//! [`doctor::Finding::folder`] is the person's folder the next start writes to
//! in settling a finding, set for a publish journal's target and for an unended
//! process whose recorded sandbox mounted its folder writable, which recovery
//! walks, with each kind's count of them ([`doctor::Findings::in_folders`]), by
//! which `oath restore`'s check weighs and words them; and
//! [`doctor::open_folder_work`] reads the publishes and undo restores a store
//! or a backup's copy holds open, through a read-only connection, which `oath
//! backup` never keeps.
//!
//! Migration 0041 holds an MCP tool's definition digest and the digest a person
//! accepted, and an instruction file's content as read and as accepted, which
//! the reference walk reads. A tool's definition digest is written at every
//! listing, and what was accepted only when a listing accepts it, keeping what
//! is stored otherwise, so a listing never undoes an acceptance; migration 0042
//! keeps the definition a person accepted beside the one listed; the mutation
//! that accepts tools at the digest listed now refuses its whole commit at any
//! other; and the selections of a session's every task are read here. An
//! instruction file's content is written as read and as accepted. Migration
//! 0043 keeps a project's local server's program beside its configuration as
//! its digest covers it, each file and digest, so a launch refused for a change
//! names the file; and [`repository::policy::list_in_force`] reads every rule
//! not withdrawn, from which a sign-in as another account to a remote MCP
//! server judges the standing answers given for it.
//!
//! Operational migration 0045, `usage_readiness`, rebuilds `python_kernels`,
//! `inference_invocations` and `credential_bindings` to admit a kernel ended
//! `IDLE` or `EVICTED`, an invocation failed `NOT_FOUND` and a binding's
//! protected key file, every row kept, and evaluation migration 0012 rebuilds
//! `benchmark_results` for the three benchmarks of long sessions. Operational
//! migration 0051, `cloud_identity`, rebuilds `credential_bindings` again to
//! admit a deployment's credential with no key kept, read from Anthropic's
//! workload identity federation or a program that prints the access. Each
//! migration takes the store's write lock before it reads whether it is
//! recorded ([`migration::apply_schema`]), so two hosts migrating one store at
//! once, a command beside a daemon making its evaluation store, both succeed,
//! the second waiting and finding each migration done. [`backup`]: a store that
//! holds anything and has a migration to apply is copied whole by
//! `VACUUM INTO`, once its copy's room above the disk's floor is checked, to
//! `backups/` beside it before the first migration ([`Database::open`],
//! [`migration::apply_schema_copying_first`]), and is refused, migrating
//! nothing, where no whole copy can be taken; the latest three copies of each
//! store are kept; a session's deletion removes them, since each holds it; and
//! the store's half of `oath backup` and `oath restore`, a database copied from
//! a read-only connection, the artifact and restore contents a copy names, each
//! placed by a hard link or a copy checked against its digest, and the restore
//! store left out of a copy. [`repository::session::list_tolerating`] is a
//! person's listing of sessions that names one whose record cannot be read
//! whole rather than failing, with each session's last activity, its turns'
//! starts and ends among it.
//!
//! Migration 0044 holds undo's eight tables, with their bare repositories in
//! [`repository::restore`]: a folder's scans, its restore points, the restore
//! store's blobs and what holds them, and a person's restore with the restore
//! points it undoes and the paths it may write, each record validated as it is
//! written; a restore's plan, which the one reference walk reads; and a
//! session's deletion that would leave a restore point or a journal naming it
//! failing at its commit. It holds too what a restore that rolls back needs:
//! `ROLLING_BACK`, a journal's staging directories, its rollback's reason and
//! the restore point around it, the unsettled check and index. A journal's
//! changes before it settles are [`repository::restore::JournalChange`]: its
//! staging and its rollback committed alone, its own point and the one around a
//! rollback in that point's own commit, its folder's outcome once; every reader
//! of a journal's state reads `OPEN` and `ROLLING_BACK` alike.
//!
//! The restore store ([`restore`]) is undo's copy of each folder's content
//! under the data directory's `restore/`, outside the artifact record model: a
//! blob written and synced to a temporary before the writer is taken, then
//! renamed into place, its shard and a new shard's parent synced and its row
//! recorded under the writer in batches of at most 2,000; a caller's last
//! commit re-checking every digest it reused, and a blob's row and then its
//! file removed only when no row names it; a scan's state, whole or a
//! difference, read back from the folder's sequence; `holders` and
//! `released_seq?`, moved with each scan's commit, and the rule for what a
//! folder may let go; a restore point's close with its counts, its change list
//! and what that list needs; and a backup that takes the restore store with the
//! store or leaves both out together. Beside `writers_since`, which finds a
//! restore as a writer of an instruction file, is undo's form of the rule for
//! what could have written a file ([`repository::restore_writers`]): many paths
//! of one span at once, scoped to the restore point's session. A session's
//! deletion removes its restore records and the restore store's rows only they
//! named, refused while a restore of it is open or another session's restore
//! names its undo history. [`repository::restore::continued_in`] finds where an
//! archived session's conversation continues, followed through the line's
//! completed restores and not known past a deleted session, and
//! [`repository::restore::forked_by`] the undo a fork's first turn is told of.
//!
//! Retention ([`restore::expiry`]) is an expiry pass over one folder, its
//! restore points past what `[undo]` keeps marked `EXPIRED`, a turn whole,
//! their change lists and the content only they needed removed, its scans'
//! states before the whole state an open point reads from removed, a folder no
//! restore point needs keeping no copy, each pass bounded and recorded by
//! `workspace.restore_point.expired`; never an open restore point or one an
//! unsettled journal names. The restore store's orphans are removed at a host's
//! start, its temporaries and, past the grace, what no row names; and doctor's
//! `restore_content_missing`, `restore_points_held` and `holders` are checked
//! as `index_stale` and rebuilt ([`doctor::restore_store`],
//! [`doctor::rebuild_restore_holders`]). A scan's record is kept cheap with no
//! rule loosened: a folder's latest state read on from the one the store read
//! last, the rows from its whole state checked as
//! [`restore::RestoreStore::state_at`] checks them ([`restore::STATES_KEPT`]);
//! a batch's temporaries synced at once before the writer is taken, and its
//! shards under it ([`restore::SYNCED_AT_ONCE`]); a commit's reused contents
//! checked in one statement ([`repository::restore::missing_blobs`]); two
//! states compared by walking them together ([`restore::ScanState::merged`]);
//! and an expiry pass asking only of the contents its kept points need.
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
//! uncommitted event.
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
pub mod backup;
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
pub mod restore;

/// The writer's longest hold, for `oath-bench`'s `WRITER_HOLD` alone
/// (`bench-writer-hold`).
#[cfg(feature = "bench-writer-hold")]
pub use db::WriterHolds;
pub use db::{Database, DatabaseConfig, SynchronousMode};
pub use error::{StoreError, StoreResult};
pub use event::{
    CommittedEvent, DeferredCause, DeletedSession, EventQuery, EventStore, EventWriter,
    SqliteEventStore, StateMutation,
};
