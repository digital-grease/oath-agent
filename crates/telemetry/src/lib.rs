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

#![forbid(unsafe_code)]

pub mod redaction;
pub mod subscriber;

pub use redaction::{TraceVisibility, redact};
pub use subscriber::init_tracing;
