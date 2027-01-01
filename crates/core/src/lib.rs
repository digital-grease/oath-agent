//! Core domain semantics for the agent harness.
//!
//! # Ownership
//!
//! This crate owns provider-, storage-, and UI-independent domain semantics:
//! typed identities, domain enums, durable domain records, and the event
//! envelope. It is the bottom of the dependency graph.
//!
//! # Forbidden dependencies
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
//!   [`ids::ArtifactId`].
//!
//! # What it holds
//!
//! Beside the domain's core records, each module holds the records of what the host does with
//! them, each beside the ones it extends.
//!
//! [`memory`] holds native memory's records: memories and their evidence and relations, proposals
//! and curation decisions, scope questions, episodes and embedding spaces. [`task`] holds a
//! delegated task's contract ([`task::ContextSpec`], [`task::WorkspaceSpec`],
//! [`task::RequestedCapability`]), a delegation's handed skills and tools, a task's taint, and a
//! contract term's origin, [`task::ContractConstraint`]; beside them sit stored budgets, a child's
//! [`agent::AgentResult`] and its findings, and the working-memory item. Pure rules over them,
//! [`operation::settle_at_start`] and the grant sweep's rule, sit beside the records they judge.
//!
//! [`plugin`] holds the interfaces a runtime plugin implements, its runs, and what a telemetry
//! exporter may; and [`remote_agent`] an agent another host runs, its card, and the states a task
//! it was given reports. [`program_agent`] holds another vendor's agent program, run here in a
//! sandbox and given a whole task, and the record of each. [`eval`] holds evaluation's vocabularies and records: what the evaluation
//! store indexes cases, runs and comparisons by, its held-out audit and its benchmarks;
//! [`harness`] the typed policy a measured experiment may tune and a person promotes, its tables
//! and their bounds; and [`mining`] what the daemon's mining queries find in the person's
//! sessions, and the drafts made from it.
//!
//! [`egress`] holds where a sandboxed process may connect and what the egress gateway records of
//! it, and refuses a wildcard destination on a public suffix wherever one is parsed, naming it, and
//! honours none stored before such wildcards were refused. It judges a suffix by
//! [`public_suffix`]: the public suffix list, its ICANN and private sections vendored beside it and
//! embedded at compile time, and a matcher of its rules, wildcards and exceptions. [`address`]
//! holds the address classes, so the host's own fetches of an MCP server's metadata refuse what the
//! egress gateway refuses.
//!
//! [`sandbox`] holds a sandbox's cgroup limits, secret references and mount sources, the secret
//! and channel masks, `TOOLCHAIN` and `BUILD_CACHE` among them; the protected path kinds, an
//! editor's settings and the secret class among them; and a spec's Landlock restriction,
//! [`sandbox::LandlockRestriction`]. [`process`] holds a process's limit reached and its applied
//! syscall filter. [`capability`] holds the `Network` and `Credential` scopes, the integration
//! scope's item, and `workspace.secret_path_read`'s built-in rule,
//! [`capability::BUILT_IN_SECRET_PATH_RULE`].
//!
//! [`mod@image`] holds which images a model may be shown by `artifact.view`, read from their
//! bytes, and what one is estimated to cost in its context; [`kernel_environment`] what a
//! requirement a person adds for a folder's kernels may be, and how their list changes; and
//! [`kernel`] a kernel's end reasons, `IDLE` and `EVICTED` among them.
//!
//! [`extension`] holds an integration's resources and prompts and a person's prompt invocation;
//! an integration's data class and whose marking taints or exempts, and the rule that what is
//! stored from a private source's answer is classed `SENSITIVE`, [`extension::stored_sensitivity`];
//! what a local server's or a skill's launch declares it may reach and hold; an MCP tool's
//! definition's digest, the digest a person accepted and the definition accepted, with
//! [`extension::IntegrationTool::held_back`] saying whether its server changed or listed it; and an
//! integration's configuration's `pin` and a stored integration's program,
//! [`extension::ProgramFile`].
//!
//! [`workspace`] holds a folder's instruction file, its content as read and as accepted,
//! `read_artifact_id` and `accepted_artifact_id`, and the instruction writer `RESTORE`.
//! [`inference`] holds the `OAUTH_SESSION`, `PROTECTED_FILE`, `ANTHROPIC_FEDERATION` and
//! `ACCESS_COMMAND` credential sources, with where an identity token comes from
//! ([`inference::IdentityTokenSource`], [`inference::TokenCommand`]), `NOT_FOUND`
//! among the persisted error classes, and `Usage::contributed`. [`context`] holds the person's own
//! standing and role, `USER_CONSTRAINT`, and an attachment's class, read from its artifact's
//! record, and whether it stays on the host, [`context::Attachment::stays_on_host`], with a
//! demand's requirement of a local route.
//!
//! [`event`] holds a patch's target on its dispatch mark, with the rule for whether the patch may
//! have written a file, [`event::DispatchedFile::may_have_written`]; an answer cut off, a
//! listing's changed tools, and the tools accepted and an account changed; the `workspace.*`
//! events of a restore point and a restore, and the restore a `session.archived` names; the task
//! held for its person, `task.continuation.held`, and the backup time it names; the previous
//! host's last sign of life on `recovery.started`; `inference.invocation.completed`'s error class;
//! and a restore's record of itself, `store.restored`, [`event::StoreRestored`]: the backup's time,
//! version (bounded, no control character) and schema and whether credentials came with it.
//!
//! [`mod@failpoint`] holds the named points the fault injection matrix kills the host at, compiled
//! in only under the `fault-injection` feature: among them the points between an artifact's rename
//! and its record, `integration.account_changing`, `exec.stopped`, a command's sandbox ended for
//! its timeout or a cancellation and its pipes read, its output and its end not yet recorded, the
//! points of the restore's engine, `restore.recorded`, and `restore.renaming`, a restore staged,
//! migrated and recorded with nothing of the data directory moved. It also holds the action
//! `call`, a test's own function run at a point in its process, and an injected full disk's error
//! saying what the system would.
//!
//! [`text`] holds the one table of the characters a person cannot see or that reorder what they
//! see, and the two functions that read it, [`text::reveal`], every one of them and every control
//! character written as its escape for a person, and [`text::strip_invisible`], the same removed
//! for a model, the tab and the line breaks kept; and [`text::shorten_path`], a path bounded for a
//! message from its middle, its file's name whole. [`secret`] holds the secret gate's patterns:
//! [`secret::screen`], which refuses text holding credential material and names the pattern, and
//! [`secret::redact`], which replaces each match with `[secret redacted: <pattern>]`, pure, so the
//! memory gate, a call the host sends off it and every export share one list.
//!
//! [`session`] holds [`session::AnswerFailure`], the two ways a `FAILED` turn's model gave no
//! answer the loop could take, cut off or empty, which evaluation counts apart and `LoopOutcome`
//! does not change for; a turn's [`session::TurnEnding`], its attempts, and its
//! [`session::TurnUsage`] with [`session::Priced`], carried by `turn.completed`, and how one call
//! and calls together are priced, `Priced::of` and `Priced::and`; and
//! [`session::ContinuationHeldReason`], `RESTORED` among its members.
//!
//! [`restore`] holds undo's records: a [`restore::RestorePoint`] for each span of a root agent's
//! work in its folder, a folder's [`restore::WorkspaceScan`]s and a person's
//! [`restore::RestoreJournal`], with its `ROLLING_BACK` state, its staging directories, its
//! rollback's reason and the restore point around a rollback; a scan state's and a change list's
//! entries, and their closed vocabularies; and [`restore::SPAN_CLOSE_WAIT`], how long a host
//! waits, for a plan or a restore asked just after a root turn ended, for the turn's span to be
//! closed, the one home of the number the shell and the editor read.
//!
//! [`config_error`] holds one shape for every configuration file's refusal,
//! [`config_error::ConfigError`], its path, layer, line and column, key, kind and nearest known
//! key, which quotes no value; and [`config_error::ConfigFault`], what a reader finds before its
//! caller says which file, placed by the TOML parser's spans. [`ids`] holds an identifier's short
//! form, [`ids::short_form`], the last eight hexadecimal digits of its UUID, and
//! [`ids::WrittenId`], how a person named one, whole or by six or more trailing digits, which
//! matches and never chooses. [`json`] holds JSON's canonical form, every object's keys sorted,
//! the one a digest of a JSON document is taken over where two encodings of it must digest alike,
//! an extension's definitions and a tool call's arguments among them.

#![forbid(unsafe_code)]

pub mod address;
pub mod agent;
pub mod artifact;
pub mod authority;
pub mod browser;
pub mod budget;
pub mod capability;
pub mod checkpoint;
pub mod citation;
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
pub mod look;
pub mod memory;
pub mod mining;
pub mod operation;
pub mod plugin;
pub mod principal;
pub mod process;
pub mod program_agent;
pub mod public_suffix;
pub mod remote_agent;
pub mod restore;
pub mod sandbox;
pub mod secret;
pub mod sensitivity;
pub mod session;
pub mod setting;
pub mod task;
pub mod testing;
pub mod text;
pub mod time;
pub mod workspace;

pub use checkpoint::{LedgerCursor, RuntimeCheckpoint};
pub use error::{DomainError, DomainResult};
pub use ids::*;
pub use time::{Clock, FixedClock, SystemClock, Timestamp};
