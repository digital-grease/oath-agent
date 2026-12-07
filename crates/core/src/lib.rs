//! Core domain semantics for the agent harness.
//!
//! # Ownership
//!
//! This crate owns provider-, storage-, and UI-independent domain semantics:
//! typed identities, domain enums, durable domain records, and the event
//! envelope. It is the bottom of the dependency graph.
//!
//! # Forbidden dependencies (`LOCKED`)
//!
//! `core` MUST NOT depend on SQLite, provider SDKs, UI libraries, sandbox
//! backends, or interoperability protocols. `scripts/check_dependency_direction.py`
//! enforces this in CI.
//!
//! # What this crate is not
//!
//! * It is not the client protocol. Public protocol DTOs live in `oath-protocol`
//!   and MUST NOT be reused as the internal domain model.
//! * It is not persistence. Table layout and migrations live in `oath-store`.
//! * It does not hold large content. Bulk data is referenced by
//!   [`ids::ArtifactId`] (`LOCKED`).
//!
//! # Milestone status
//!
//! Defined the types listed ("Initial Schema Priority"); later milestones added their own records beside
//! them. Added native memory's records in [`memory`]: memories and their evidence and relations,
//! proposals and curation decisions, scope questions, episodes and embedding spaces. Added a delegated
//! task's contract ([`task::ContextSpec`], [`task::WorkspaceSpec`], [`task::RequestedCapability`]),
//! stored budgets, a child's [`agent::AgentResult`] and its findings, and the working-memory item. Added
//! pure rules over them, [`operation::settle_at_start`] and the grant sweep's rule, beside the records
//! they judge, and [`mod@failpoint`], the named points the fault injection matrix kills the host at,
//! compiled in only under the `fault-injection` feature. Added [`plugin`]: the interfaces a runtime
//! plugin implements, its runs, and what a telemetry exporter may; and [`remote_agent`]: an agent
//! another host runs, its card, and the states a task it was given reports. Added [`eval`], evaluation's
//! vocabularies and records: what the evaluation store indexes cases, runs and comparisons by, and its
//! held-out audit, [`harness`]: the typed policy a measured experiment may tune and a person promotes,
//! its tables and their bounds; and [`mining`]: what the daemon's mining queries find in the person's
//! sessions, and the drafts made from it. Added [`egress`]: where a sandboxed process may connect, and
//! what the egress gateway records of it, with the sandbox's cgroup limits, secret references and new
//! mount sources in [`sandbox`], a process's limit reached and applied syscall filter in [`process`],
//! and the `Network` and `Credential` scopes in [`capability`]. Added [`mod@image`]: which images a
//! model may be shown by `artifact.view`, read from their bytes, and what one is estimated to cost in
//! its context; and [`kernel_environment`]: what a requirement a person adds for a folder's kernels may
//! be, and how their list changes. Added its records beside the ones they extend: a task's taint and a
//! delegation's handed skills and tools in [`task`], a folder's instruction file in [`workspace`], an
//! integration's resources and prompts and a person's prompt invocation in [`extension`], the
//! integration scope's item in [`capability`], and the `OAUTH_SESSION` credential source in
//! [`inference`]; and in [`extension`] too, an integration's data class and whose marking taints or
//! exempts, and what a local server's or a skill's launch declares it may reach and hold. Moved address
//! classes here, to [`address`], so the host's own fetches of an MCP server's metadata refuse what the
//! egress gateway refuses. Added a contract term's origin, [`task::ContractConstraint`], and the
//! person's own standing and role, `USER_CONSTRAINT`, in [`context`], and a patch's target on its
//! dispatch mark, with the rule for whether the patch may have written a file,
//! [`event::DispatchedFile::may_have_written`]; an attachment's class, read from its artifact's record,
//! and whether it stays on the host, [`context::Attachment::stays_on_host`], with a demand's requirement
//! of a local route; and what is stored from a private source's answer is classed `SENSITIVE`,
//! [`extension::stored_sensitivity`]. Added security and correctness hardening's records beside the ones
//! they extend: an editor's settings and the secret class among the protected path kinds, the secret and
//! channel masks among the mount sources and a spec's Landlock restriction,
//! [`sandbox::LandlockRestriction`], in [`sandbox`]; `workspace.secret_path_read`'s built-in rule,
//! [`capability::BUILT_IN_SECRET_PATH_RULE`]; an answer cut off, a listing's changed tools, and the
//! tools accepted and an account changed, in [`event`]; and the failpoint action `call`, a test's own
//! function run at a point in its process, in [`mod@failpoint`]. Each later unit builds what reads them.
//! Its fifth added the points between an artifact's rename and its record, and an injected full disk's
//! error saying what the system would. Its sixth added [`public_suffix`]: the public suffix list, its
//! ICANN and private sections vendored beside it and embedded at compile time, and a matcher of its
//! rules, wildcards and exceptions, by which [`egress`] refuses a wildcard destination on a public
//! suffix wherever one is parsed, naming it, and honours none stored before. Its seventh added [`text`]:
//! the one table of the characters a person cannot see or that reorder what they see, and the two
//! functions that read it, [`text::reveal`], every one of them and every control character written as
//! its escape for a person, and [`text::strip_invisible`], the same removed for a model, the tab and the
//! line breaks kept; and [`text::shorten_path`], a path bounded for a message from its middle, its
//! file's name whole. Its eighth moved the secret gate's patterns into [`secret`]: [`secret::screen`],
//! which refuses text holding credential material and names the pattern, and [`secret::redact`], which
//! replaces each match with `[secret redacted: <pattern>]`, pure, so the memory gate, a call the host
//! sends off it and every export share one list; and gave an MCP tool its definition's digest, the
//! digest a person accepted and the definition accepted, [`extension::IntegrationTool::held_back`]
//! saying whether its server changed or listed it. Its ninth gave an integration's configuration its
//! `pin` and a stored integration its program, [`extension::ProgramFile`]; an instruction file its
//! content as read and as accepted, `read_artifact_id` and `accepted_artifact_id`; and the failpoint
//! `integration.account_changing`. Its tenth added [`session::AnswerFailure`], the two ways a `FAILED`
//! turn's model gave no answer the loop could take, cut off or empty, which evaluation counts apart and
//! `LoopOutcome` does not change for. Its eleventh added the failpoint `exec.stopped`, a command's
//! sandbox ended for its timeout or a cancellation and its pipes read, its output and its end not yet
//! recorded. Added [`restore`]: undo's records, a [`restore::RestorePoint`] for each span of a root
//! agent's work in its folder, a folder's [`restore::WorkspaceScan`]s and a person's
//! [`restore::RestoreJournal`], a scan state's and a change list's entries, and their closed
//! vocabularies; the instruction writer `RESTORE` in [`workspace`]; and in [`event`] the six
//! `workspace.*` events of a restore point and a restore, awaiting their emitters, and the restore a
//! `session.archived` names. Each later unit builds what writes and reads them; the seventh gave the
//! journal `ROLLING_BACK`, its staging directories, its rollback's reason and the restore point around a
//! rollback, and the failpoints of the restore's engine in [`mod@failpoint`]. Added usage readiness's
//! records: in [`session`] a turn's [`session::TurnEnding`], its attempts and its [`session::TurnUsage`]
//! with [`session::Priced`], carried by `turn.completed` as `ending?` and `usage?`, and
//! [`session::ContinuationHeldReason`]; in [`event`] the task held for its person,
//! `task.continuation.held`, awaiting its emitter, and `recovery.started`'s
//! `previous_host_last_alive_at?`; `NOT_FOUND` among the persisted error classes and `PROTECTED_FILE`
//! among a binding's sources in [`inference`]; `IDLE` and `EVICTED` among a kernel's end reasons in
//! [`kernel`]; the mount sources `TOOLCHAIN` and `BUILD_CACHE` in [`sandbox`]; and three benchmarks in
//! [`eval`]. ('s second half, 10b, gave [`session::Priced`] how one call and calls together are priced,
//! `Priced::of` and `Priced::and`, `Usage::contributed`, and `inference.invocation.completed` its
//! `error_class?`.) Each later unit builds what writes and reads them; are placed by the units that
//! reach them. Added [`config_error`]: one shape for every configuration file's refusal,
//! [`config_error::ConfigError`], its path, layer, line and column, key, kind and nearest known key,
//! which quotes no value; and [`config_error::ConfigFault`], what a reader finds before its caller says
//! which file, placed by the TOML parser's spans. Added an identifier's short form, [`ids::short_form`],
//! the last eight hexadecimal digits of its UUID, and [`ids::WrittenId`], how a person named one, whole
//! or by six or more trailing digits, which matches and never chooses.
//!
//! Added a restore's record of itself: in [`event`] `store.restored`, [`event::StoreRestored`], the
//! backup's time, version (bounded, no control character) and schema and whether credentials came with
//! it, and `task.continuation.held`'s `backup_taken_at?`; `RESTORED` among
//! [`session::ContinuationHeldReason`]'s members; and the failpoint `restore.recorded` in
//! [`mod@failpoint`]. Its sweep added the failpoint `restore.renaming`, a restore staged, migrated and
//! recorded with nothing of the data directory moved, and [`restore::SPAN_CLOSE_WAIT`], how long a host
//! waits, for a plan or a restore asked just after a root turn ended, for the turn's span to be closed,
//! the one home of the number the shell and the editor read.
//!
//! After the first release, the measurement fixes before the first evaluation baseline added [`json`]:
//! JSON's canonical form, every object's keys sorted, the one a digest of a JSON document is taken over
//! where two encodings of it must digest alike, an extension's definitions and a tool call's arguments
//! among them.

#![forbid(unsafe_code)]

pub mod address;
pub mod agent;
pub mod artifact;
pub mod authority;
pub mod budget;
pub mod capability;
pub mod checkpoint;
pub mod config_error;
pub mod context;
pub mod egress;
pub mod error;
pub mod eval;
pub mod event;
pub mod extension;
pub mod failpoint;
pub mod harness;
pub mod ids;
pub mod image;
pub mod inference;
pub mod json;
pub mod kernel;
pub mod kernel_environment;
pub mod memory;
pub mod mining;
pub mod operation;
pub mod plugin;
pub mod principal;
pub mod process;
pub mod public_suffix;
pub mod remote_agent;
pub mod restore;
pub mod sandbox;
pub mod secret;
pub mod sensitivity;
pub mod session;
pub mod task;
pub mod testing;
pub mod text;
pub mod time;
pub mod workspace;

pub use checkpoint::{LedgerCursor, RuntimeCheckpoint};
pub use error::{DomainError, DomainResult};
pub use ids::*;
pub use time::{Clock, FixedClock, SystemClock, Timestamp};
