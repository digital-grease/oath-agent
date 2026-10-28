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
//! record. Nothing here stores anything; it decides what may be *shown*.
//!
//! # Harness experiments
//!
//! [`trace`], [`eval`] and [`compare`] are the pure half first slice: a
//! versioned trace bundle, the evaluation records it is compared under, and the
//! comparison. [`metrics`] is: a run's memory, retrieval, context, tool,
//! latency and duplicate-work metrics, decided from evidence the host reads.
//! [`experiment`] is its controlled experiment: the manifest for, paired trials
//! reported per case and as distributions, and the release gates that block
//! promotion. [`regret`] is routing regret over a run's eligible routes,
//! measured in evaluation only. [`mining`] is the daemon's mining queries over
//! one session's records, and which queries' findings recur. They take records
//! as values and return values. Reading the store, running a case and writing
//! an export directory are host work, and live in `oath_runtime::eval`, which
//! can reach the store and this crate cannot.
//!
//! # Export
//!
//! [`export`] is the trace projection a runtime plugin's telemetry exporter
//! is given: one record per ledger event, spans derived from lifecycle events,
//! at `METADATA` or `SAFE` and never `FULL`.

#![forbid(unsafe_code)]

pub mod compare;
pub mod eval;
pub mod experiment;
pub mod export;
pub mod metrics;
pub mod mining;
pub mod redaction;
pub mod regret;
pub mod subscriber;
pub mod trace;

pub use redaction::{TraceVisibility, redact};
pub use subscriber::{init_tracing, init_tracing_on_stderr};
