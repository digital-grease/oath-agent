//! Tracing and evaluation common types.
//!
//! # Ownership
//!
//! This crate owns trace projection, metrics, OpenTelemetry mapping, and
//! evaluation common types.
//!
//! # The rule this crate exists to enforce
//!
//! > Tracing SHOULD NOT create a second competing history database.
//!
//! A trace is a *projection* of the canonical event ledger, not a parallel
//! record. Nothing here stores anything; it decides what may be *shown*: a
//! trace's visibility and redaction ([`redaction`]).
//!
//! # Harness experiments
//!
//! [`trace`], [`eval`] and [`compare`] are the pure half first slice: a versioned
//! trace bundle, the evaluation records it is compared under, the case format and
//! its oracles among them, and the comparison. [`metrics`] is: a run's memory,
//! retrieval, context, tool, latency and duplicate-work metrics, decided from
//! evidence the host reads. [`experiment`] is its controlled experiment: the
//! manifest for, paired trials reported per case and as distributions, the reports,
//! the release gates that block promotion, and the proposer's proposals. [`regret`]
//! is routing regret over a run's eligible routes and its utility, measured in
//! evaluation only. [`mining`] is the daemon's mining queries over one session's
//! records, and which queries' findings recur. They take records as values and
//! return values. Reading the store, running a case and writing an export directory
//! are host work, and live in `oath_runtime::eval`, which can reach the store and
//! this crate cannot.
//!
//! # Export
//!
//! [`export`] is the trace projection a runtime plugin's telemetry exporter
//! is given: one record per ledger event, spans derived from lifecycle events, at
//! `METADATA` or `SAFE` and never `FULL`.
//!
//! # Secrets at the edge
//!
//! What leaves the host carries no credential the secret gate's patterns know. A
//! plugin's export record's attributes and a trace bundle's text, an operation's
//! failure and a fragment's source and reasons, pass through
//! `oath_core::secret::redact` at every visibility, `FULL` included, each match
//! replaced by `[secret redacted: <pattern>]`. What is recorded stays as recorded:
//! redaction here is by content, beside [`redaction`]'s by classification, and both
//! apply.

//! # A model's answers
//!
//! A run's record names, beside a `FAILED` outcome, whether its model's answers
//! were cut off or empty, [`eval::EvalRunRecord::answer_failure`], each a failure
//! of its own and never a completed turn.
//!
//! # Approval fatigue
//!
//! [`metrics::MetricName`] names `QUESTIONS_ASKED` and `QUESTIONS_COVERED`, the
//! questions a case asked its person and the calls a standing answer given earlier
//! in it covered, which the milestone's computes with a case's scripted person
//! ([`eval::ScriptedPerson`], `person` on a case), each a count of metadata; a
//! case's `max_questions` is judged by the hard gate
//! [`eval::HardGate::QuestionsWithinBudget`].
//!
//! # The host's log
//!
//! [`init_tracing`] writes every command's log to standard error, never standard
//! output, and [`init_daemon_log`] a daemon's to its own file,
//! [`log::RotatingLog`]: rotated, bounded in lines a second, the person's alone,
//! each line, either way, through `oath_core::secret::redact` and the host's
//! scrubber of what its resolver handed out. Operational text, read by a person
//! and never back by the host.

#![forbid(unsafe_code)]

pub mod compare;
pub mod eval;
pub mod experiment;
pub mod export;
pub mod log;
pub mod metrics;
pub mod mining;
pub mod redaction;
pub mod regret;
pub mod subscriber;
pub mod trace;

pub use redaction::{TraceVisibility, redact};
pub use subscriber::{init_daemon_log, init_tracing, init_tracing_scrubbed};
